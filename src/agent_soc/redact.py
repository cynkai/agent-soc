"""Secret patterns, masking, and privacy helpers.

Nothing in this module performs network I/O. All masking is deterministic and
local so that report excerpts never contain raw credential material.
"""

from __future__ import annotations

import bisect
import os
import re
from collections.abc import Iterator
from dataclasses import dataclass
from urllib.parse import urlsplit, urlunsplit

from .models import Severity
from .stand_ins import MAX_STAND_IN, is_stand_in

MAX_EXCERPT = 180


@dataclass(frozen=True)
class SecretPattern:
    name: str
    regex: re.Pattern[str]
    severity: Severity


# Order matters: more specific patterns are listed before broader ones.
SECRET_PATTERNS: tuple[SecretPattern, ...] = (
    SecretPattern(
        "private_key_block",
        re.compile(r"-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY(?: BLOCK)?-----"),
        Severity.CRITICAL,
    ),
    SecretPattern(
        "aws_access_key",
        re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
        Severity.HIGH,
    ),
    SecretPattern(
        "github_token",
        re.compile(
            r"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{22,})\b"
        ),
        Severity.HIGH,
    ),
    SecretPattern(
        "slack_token",
        re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b"),
        Severity.HIGH,
    ),
    SecretPattern(
        "anthropic_api_key",
        re.compile(r"\bsk-ant-[A-Za-z0-9_-]{20,}\b"),
        Severity.HIGH,
    ),
    SecretPattern(
        "openai_api_key",
        re.compile(r"\bsk-(?!ant-)(?:proj-|svcacct-)?[A-Za-z0-9_-]{20,}\b"),
        Severity.HIGH,
    ),
    SecretPattern(
        "stripe_live_key",
        re.compile(r"\b(?:sk|rk)_live_[0-9A-Za-z]{16,}\b"),
        Severity.HIGH,
    ),
    SecretPattern(
        "google_api_key",
        re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"),
        Severity.HIGH,
    ),
    SecretPattern(
        "jwt",
        re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
        Severity.HIGH,
    ),
)

GENERIC_CREDENTIAL_NAME = "generic_credential_assignment"
# The value of a credential field: quoted, bare, or the string that a call takes,
# as in SecretStr("..."). Matching the call instead would leave the string readable.
_CREDENTIAL_VALUE = (
    r"""(?:(?:[\w$.:!?<>-]{1,100}\((?:[\w$.:()=]{0,100}[(=])?\s*[a-zA-Z]{0,2})?"""
    r"""(?:"(?P<double>(?:[^"\\\r\n]|\\.)*)"|'(?P<single>(?:[^'\\\r\n]|\\.)*)')"""
    r"""|["']?(?P<bare>[^\s"';,]{8,}))"""
)
_GENERIC_CREDENTIAL_RE = re.compile(
    r"(?i)(?P<key_quote>[\"']?)\b(?:password|passwd|pwd|secret|token|api[_-]?key|api[_-]?secret|"
    r"secret[_-]?key|access[_-]?key|access[_-]?token|auth[_-]?token|refresh[_-]?token|"
    r"id[_-]?token|session[_-]?token|private[_-]?token|client[_-]?secret|"
    r"webhook[_-]?secret|signing[_-]?secret|account[_-]?key|shared[_-]?access[_-]?key|"
    r"sas[_-]?token|credentials?)\b(?P=key_quote)\s*[:=]\s*" + _CREDENTIAL_VALUE
)

# Catch compound provider field names where the secret keyword is embedded in a
# larger underscore-delimited key (e.g. aws_secret_access_key). The left
# boundary allows underscores so the keyword can match mid-token, but the full
# key must still look like a secret field name.
#
# This is intentionally split into "find a key token" + "validate suffix" in
# Python. A single regex with a nested [a-z0-9]+(?:[_-][a-z0-9]+)* prefix
# before the keyword alternation backtracks catastrophically on adversarial
# underscore-heavy tokens (e.g. a_a_a_a_...=value).
_COMPOUND_CREDENTIAL_KEY_RE = re.compile(
    r"(?i)(?P<key_quote>[\"']?)(?<![A-Za-z0-9])"
    r"(?P<key>[a-z0-9][a-z0-9_-]{0,200})"
    r"(?![A-Za-z0-9])(?P=key_quote)\s*[:=]\s*"
)
_COMPOUND_CREDENTIAL_VALUE_RE = re.compile(_CREDENTIAL_VALUE)
_COMPOUND_SECRET_SUFFIX_RE = re.compile(
    r"(?i)(?:^|[_-])(?:secret[_-]?access[_-]?key|shared[_-]?access[_-]?key|secret[_-]?key|access[_-]?key|account[_-]?key"
    r"|api[_-]?key|api[_-]?secret|auth[_-]?token|access[_-]?token|refresh[_-]?token"
    r"|private[_-]?token|session[_-]?token|sas[_-]?token|client[_-]?secret|webhook[_-]?secret|signing[_-]?secret"
    r"|password|passwd|pwd|secret|token|credential|credentials)$"
)

_AUTHORIZATION_RE = re.compile(
    r"""(?i)\b(?:proxy-)?authorization["']?[ \t]*:[ \t]*["']?"""
    r"(?:basic|bearer)[ \t]+([a-z0-9._~+/-]{8,}=*)"
)


def _credential_spans(text: str) -> Iterator[tuple[int, int, str, Severity, int]]:
    """Yield the span, name and severity of each value, and where its field begins.

    Spans may overlap: what follows a field can be another field, as in
    "credentials: {password: ...}", and only the inner one has the credential.
    """
    for header in _AUTHORIZATION_RE.finditer(text):
        start, end = header.span(1)
        yield start, end, "authorization", Severity.HIGH, header.start()
    position = 0
    while assignment := _GENERIC_CREDENTIAL_RE.search(text, position):
        start, end = assignment.span(assignment.lastindex)
        if end - start >= 8:
            yield start, end, GENERIC_CREDENTIAL_NAME, Severity.MEDIUM, assignment.start()
        position = _next_field(start, end)
    # Compound keys are validated in Python (not a single backtracking regex)
    # so hostile underscore-heavy tokens cannot cause catastrophic backtracking.
    position = 0
    while key_match := _COMPOUND_CREDENTIAL_KEY_RE.search(text, position):
        position = key_match.end()
        key = key_match.group("key")
        if "_" not in key and "-" not in key:
            continue
        if not _COMPOUND_SECRET_SUFFIX_RE.search(key):
            continue
        value_match = _COMPOUND_CREDENTIAL_VALUE_RE.match(text, key_match.end())
        if not value_match:
            continue
        group = value_match.lastgroup
        if group is None:
            continue
        start, end = value_match.span(group)
        if end - start >= 8:
            yield start, end, GENERIC_CREDENTIAL_NAME, Severity.MEDIUM, key_match.start()
        position = _next_field(position, end)


def _next_field(start: int, end: int) -> int:
    """Tell where to go on after a value: inside it, but only near the end of a long one.

    A long value is a credential itself, so a field in it matters only if its
    own value goes on behind it. Repeated fields would take quadratic time.
    """
    return max(start, end - MAX_STAND_IN)


_PEM_MARKER_RE = re.compile(
    r"-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY(?: BLOCK)?-----"
    r"|-----END (?:[A-Z0-9 ]+ )?PRIVATE KEY(?: BLOCK)?-----"
)
_PEM_REDACTED = "[REDACTED:private_key_block]"


def _pem_spans(text: str) -> list[tuple[int, int]]:
    spans: list[tuple[int, int]] = []
    start: int | None = None
    for match in _PEM_MARKER_RE.finditer(text):
        if match.group(0).startswith("-----BEGIN"):
            if start is None:
                start = match.start()
        elif start is not None:
            spans.append((start, match.end()))
            start = None
    if start is not None:
        # Mirror the regex ``$``: it matches before a final newline, so an
        # unclosed block keeps that newline.
        end = len(text) - 1 if text.endswith("\n") else len(text)
        spans.append((start, end))
    return spans


def _mask_pem_blocks(text: str) -> str:
    spans = _pem_spans(text)
    if not spans:
        return text
    parts: list[str] = []
    last = 0
    for begin, end in spans:
        parts.append(text[last:begin])
        parts.append(_PEM_REDACTED)
        last = end
    parts.append(text[last:])
    return "".join(parts)

_PLACEHOLDER_HINTS = (
    "example",
    "placeholder",
    "changeme",
    "your_",
    "your-",
    "dummy",
    "sample",
    "xxxx",
    "****",
    "<",
    ">",
    "${",
    "{{",
    "os.environ",
    "process.env",
    "getenv",
    "redacted",
    "todo",
)


def _is_placeholder(value: str) -> bool:
    lowered = value.lower().strip("\"'")
    if not lowered or len(set(lowered)) <= 1:
        return True
    if any(hint in lowered for hint in _PLACEHOLDER_HINTS):
        return True
    if lowered.startswith("$") or lowered.startswith("%"):
        return True
    return False


@dataclass(frozen=True)
class SecretMatch:
    name: str
    severity: Severity
    start: int
    end: int
    masked: str


def find_secrets(text: str) -> list[SecretMatch]:
    """Return non-overlapping secret matches in `text`, with masked values only."""
    if not text:
        return []
    matches: list[SecretMatch] = []
    # Kept spans stay sorted and disjoint, so an overlap check is two bisects.
    # A list of raw spans with a linear scan per candidate is quadratic when a
    # hostile transcript repeats thousands of token-shaped values.
    spans: list[tuple[int, int]] = []

    def overlaps(start: int, end: int) -> bool:
        index = bisect.bisect_left(spans, (start, end))
        if index > 0 and spans[index - 1][1] > start:
            return True
        return index < len(spans) and spans[index][0] < end

    def keep(start: int, end: int) -> None:
        # Matches normally arrive in order, so appending stays O(1); out-of-order
        # spans are rare and fall back to an insertion.
        if spans and start < spans[-1][0]:
            bisect.insort(spans, (start, end))
        else:
            spans.append((start, end))

    for pattern in SECRET_PATTERNS:
        for m in pattern.regex.finditer(text):
            if overlaps(m.start(), m.end()):
                continue
            keep(m.start(), m.end())
            value = m.group(0)
            matches.append(
                SecretMatch(
                    name=pattern.name,
                    severity=pattern.severity,
                    start=m.start(),
                    end=m.end(),
                    masked=_mask_value(value),
                )
            )
    for vs, ve, name, severity, field in _credential_spans(text):
        if _is_placeholder(text[vs:ve]):
            continue
        if name == GENERIC_CREDENTIAL_NAME and is_stand_in(text, field, vs, ve):
            continue
        if overlaps(vs, ve):
            continue
        keep(vs, ve)
        matches.append(
            SecretMatch(
                name=name,
                severity=severity,
                start=vs,
                end=ve,
                masked="[REDACTED]",
            )
        )
    matches.sort(key=lambda item: item.start)
    return matches


def mask_for_excerpts(text: str, matches: list[SecretMatch]) -> tuple[str, list[int]]:
    """Mask before slicing and map each finding to its marker in the safe text."""
    # Spans are (start, end, replacement). Match spans use named markers so
    # offsets point at a stable redaction label; other spans mask secrets that
    # may not be represented as SecretMatch objects (userinfo URLs, PEM blocks,
    # credential assignments/placeholders).
    spans: list[tuple[int, int, str]] = [
        (m.start, m.end, f"[REDACTED:{m.name}]") for m in matches
    ]
    spans.extend((start, end, _PEM_REDACTED) for start, end in _pem_spans(text))
    # A credential may contain a more specific token, or be a placeholder
    # suppressed by detection. Its entire value still needs masking.
    spans.extend((start, end, f"[REDACTED:{name}]") for start, end, name, *_ in _credential_spans(text))
    # Never copy a URL path back over an overlapping credential span.
    spans.extend((m.start(), m.end(), "[REDACTED:url]") for m in _URL_RE.finditer(text))

    pieces = []
    offsets = []
    cursor = length = index = 0
    for start, end, marker in sorted(spans):
        if start >= cursor:
            pieces.append(text[cursor:start])
            pieces.append(marker)
            position = length + start - cursor
            length = position + len(marker)
        if end <= cursor:
            continue
        # Overlapping spans share the first marker.
        cursor = end
        while index < len(matches) and matches[index].start < end:
            offsets.append(position)
            index += 1
    pieces.append(text[cursor:])
    return "".join(pieces), offsets


def _mask_value(value: str, keep: int = 4) -> str:
    if len(value) <= keep:
        return "*" * len(value)
    return f"{value[:keep]}***[{len(value)} chars]"


_SAFE_PREFIX_RE_CACHE: dict[str, re.Pattern[str]] = {}


# Anchor scheme starts to avoid retrying every suffix of long identifiers.
_URL_RE = re.compile(
    r"""(?i)(?:(?<![a-z0-9+.-])[a-z][a-z0-9+.-]*://|(?<!:)//)"""
    # Require @ in the authority before consuming the rest. This also finds
    # credentialed URLs embedded in an ordinary URL's query string.
    r"""[^\s'"<>/?#@]*@[^\s'"<>]*"""
)


def _mask_url_userinfo(text: str) -> str:
    return _URL_RE.sub(lambda m: redact_url(m[0]), text)


def _mask_fields(text: str) -> str:
    pieces: list[str] = []
    cursor = 0
    for start, end, *_ in sorted(_credential_spans(text), key=lambda span: span[:2]):
        if start >= cursor:
            pieces += text[cursor:start], "[REDACTED:credential]"
        cursor = max(cursor, end)
    return "".join(pieces) + text[cursor:]


def mask_credentials(snippet: str) -> str:
    """Mask credential shapes without truncating or normalizing metadata."""
    snippet = _mask_pem_blocks(snippet)
    snippet = _mask_url_userinfo(snippet)
    snippet = _AUTHORIZATION_RE.sub(
        lambda m: m[0][:m.start(1) - m.start()] + "[REDACTED:authorization]", snippet
    )
    for pattern in SECRET_PATTERNS:
        snippet = pattern.regex.sub(
            lambda m, name=pattern.name: f"[REDACTED:{name}]", snippet
        )
    return _mask_fields(snippet)


def redact_text(text: str, max_len: int = MAX_EXCERPT, around: int | None = None) -> str:
    """Redact known secret shapes and return a single-line, length-capped excerpt.

    If `around` is given, the excerpt is centered on that character offset.
    """
    if not text:
        return ""
    # Only a bounded window is ever visible, so never run the masking regexes
    # over a whole multi-megabyte payload: that is linear per call but called
    # once per match. Extra context lets patterns that span the cut still match.
    if around is None:
        start = 0
        end = min(len(text), max_len + 4096)
    else:
        start = max(0, around - max_len // 3)
        end = min(len(text), start + max_len)
        if end == len(text):
            start = max(0, end - max_len)

    # Replacing CR/LF/TAB is length-preserving, so slice first then normalize.
    snippet = text[start:end].replace("\r", " ").replace("\n", " ").replace("\t", " ")
    snippet = mask_credentials(snippet)
    snippet = re.sub(r"\s+", " ", snippet).strip()
    truncated = len(snippet) > max_len
    if truncated:
        snippet = snippet[: max_len - 1] + "…"
    prefix = "…" if start > 0 else ""
    suffix = "…" if end < len(text) and not truncated else ""
    return f"{prefix}{snippet}{suffix}"


def redact_url(url: str) -> str:
    """Keep scheme/host/path only; drop userinfo, query, and fragment."""
    raw = url.strip()
    try:
        parts = urlsplit(raw)
    except ValueError:
        return "[unparseable-url]"
    # Scheme-relative URLs (//host/...) parse with an empty scheme but a valid
    # hostname; preserve them without reintroducing userinfo.
    scheme = parts.scheme
    if not parts.hostname:
        return "[unparseable-url]"
    if not scheme and not raw.startswith("//"):
        return "[unparseable-url]"
    try:
        port = parts.port
    except ValueError:
        port = None
    netloc = parts.hostname
    if ":" in netloc:
        netloc = f"[{netloc}]"
    if port is not None:
        netloc = f"{netloc}:{port}"
    # A shortened token may no longer match its credential pattern.
    path = redact_text(parts.path, max_len=60)
    query_marker = "?[redacted]" if parts.query else ""
    out = urlunsplit((scheme, netloc, path, "", "")) + query_marker
    for pattern in SECRET_PATTERNS:
        out = pattern.regex.sub(
            lambda m, name=pattern.name: f"[REDACTED:{name}]", out
        )
    return out


def compact_path(path: str | None) -> str:
    """Display paths relative to $HOME when possible."""
    if not path:
        return ""
    try:
        home = os.path.expanduser("~")
        expanded = os.path.expanduser(path)
        if expanded == home:
            return "~"
        if expanded.startswith(home + os.sep):
            return "~" + expanded[len(home) :]
    except Exception:  # pragma: no cover - defensive
        return path
    return path
