"""Secret patterns, masking, and privacy helpers.

Nothing in this module performs network I/O. All masking is deterministic and
local so that report excerpts never contain raw credential material.
"""

from __future__ import annotations

import bisect
import os
import re
import string
from collections.abc import Iterator
from dataclasses import dataclass
from urllib.parse import urlsplit, urlunsplit

from .models import Severity
from .stand_ins import is_stand_in, looks_random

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
# Where a word begins in a name such as `db_password`, `DB-PASSWORD` or `dbPassword`.
_EDGE = r"(?:(?<![a-z0-9])|(?-i:(?<=[a-z0-9])(?=[A-Z])))"
# The end of the name of a field. "pass" and "pwd" also end other words, such as "bypass".
_NAME_END = (
    r"(?=[acempst])(?:passw(?:or)?d|passphrase|secret|token|credentials?"
    r"|(?:api|access|account|secret|private|encryption|signing|master)[ _-]?key"
    rf"|{_EDGE}(?:pass|pwd))(?:[_-]?\d{{1,2}})?"
)
_FIELD_RE = re.compile(rf"""(?i){_NAME_END}(?:["']\]?)?\s*(?P<separator>[:=])\s*""")
_NAME_CHARACTERS = string.ascii_letters + string.digits + "_-"
# A namespace, and tokens that stand for a page or a request. These values are not even masked,
# so this must not depend on the text in front of the name: excerpts join lines.
_OTHER_FIELD_RE = re.compile(
    rf"(?i).*pass::|(?:.*{_EDGE}(?:next|prev|previous|first|last|start|starting|end"
    r"|page|pagination|continuation|sync|skip|resume|sequence|forward|backward|idempotency|client[_-]?request)"
    r"|-{0,2}(?:change|lock|creation|(?-i:[Cc]lient(?=T|-))))[_-]?token(?![\w-])"
)

_STRING = r"""[a-zA-Z@$]{0,2}(?:"(?P<double>(?:[^"\\\r\n]|\\.)*)"|'(?P<single>(?:[^'\\\r\n]|\\.)*)')"""
_TYPE = r"[A-Za-z_.&<>\[\]?]{1,60}(?:[ \t]*\|[ \t]*[A-Za-z_]{1,60}){0,3}"
# A value is a string or a bare word. A string can have a type in front of it, as in
# `name: str = "..."`, or another operator than ":" and "=".
_VALUE_RE = re.compile(
    rf"(?::=|=>?|:(?:[ \t]*{_TYPE}[ \t]*=)?)\s*{_STRING}"
    r"""|[:=]\s*["']?(?P<bare>[^\s"';,]{8,})"""
)
# The strings of an expression, with their name if they are the value of a key or an
# argument, and the characters that may end the expression.
_EXPRESSION_RE = re.compile(
    r"""(?<![\w\\])(?:(?P<quote>["']?)(?P<name>[\w.-]{1,60})(?P=quote)(?::|\s*=>?)\s*)?"""
    + _STRING
    + r"""|[ \t]+|["'()\[\]{},;\r\n]"""
)

# An option of a command and its value, also in a list: `--db-password VALUE`, `-Token "VALUE"`,
# `"--api-key", "VALUE"` and `-u USER:VALUE`. A match ends before the name, so that a value with
# an unclosed quote does not hide the next option.
_OPTION_RE = re.compile(
    rf"""(?i)-(?<![\w-]-)(?=-?(?!-|(?:no|ask|show|reset|with|use)-)(?:(?P<name>[\w-]{{0,60}}?{_NAME_END})"""
    r"""|(?P<user>[a-z]{0,5}u|(?:proxy-)?user))(?:[ \t]+|=(?<=user=)|["'],\s*(?=["']))"""
    r"""(?:"(?P<double>[^\s"-][^"\r\n]*)"(?!:)|'(?P<single>[^\s'-][^'\r\n]*)'(?!:)"""
    r"""|(?P<bare>[^\s"'`;|&<>()\\-][^\s"'`;|&<>()]*)))"""
)

_AUTHORIZATION_RE = re.compile(
    r"""(?i)\b(?:proxy-)?authorization["']?[ \t]*:[ \t]*["']?"""
    r"(?:basic|bearer)[ \t]+([a-z0-9._~+/-]{8,}=*)"
)


def _credential_fields(text: str) -> Iterator[tuple[int, int, int]]:
    """Yield the separator, the name and the value of each credential field."""
    for field in _FIELD_RE.finditer(text):
        before = text[max(0, field.start() - 200) : field.start()]
        name = field.start() - len(before) + len(before.rstrip(_NAME_CHARACTERS))
        if not _OTHER_FIELD_RE.match(text, name, field.end() + 1):
            yield field.start("separator"), name, field.end()


def _strings_in_code(text: str, start: int, spaced: bool) -> Iterator[tuple[int, int, bool]]:
    """Yield the strings of an expression, such as arguments and default values.

    Also tell whether a string can be the value of the field in front of the expression.
    One with a name of its own, as in `id: "..."`, is something else.
    """
    depth = 0
    for token in _EXPRESSION_RE.finditer(text, start):
        character = token[0]
        if token.start() > start + 150:
            return
        if token.lastindex:
            is_key = depth and text[token.end() : token.end() + 1] == ":" or re.search(
                r"[\w)\]]\[$", text[max(0, token.start() - 2) : token.start()]
            )
            if not is_key:
                name = token["name"]
                yield *token.span(token.lastindex), not name or bool(re.search("(?i)value|default", name))
        elif character in "([{":
            depth += 1
        elif character in ")]}" and depth:
            depth -= 1
        elif character in ")]}\"'" or not depth and (character in ",;\r\n" or not spaced):
            return


def _option_values(text: str) -> Iterator[tuple[int, int, int]]:
    """Yield the name and the value of each option that takes a credential."""
    for option in _OPTION_RE.finditer(text):
        name = option.start()
        start, end = option.span(option.lastindex)
        if option["user"]:
            _, colon, password = text[start:end].partition(":")
            if not colon or password.startswith("/"):  # `-u https://...`
                continue
            if password:
                start = end - len(password)
            else:  # `-u VALUE:`
                end -= 1
        elif _OTHER_FIELD_RE.match(text, name, option.end("name")):
            continue
        yield name, start, end


def _credential_spans(text: str) -> Iterator[tuple[int, int, str, Severity, bool]]:
    """Yield the span, name and severity of each value, and whether to report it.

    Code or a placeholder in the place of a value is masked, but not reported.
    The credential can still be a string in this code, as in SecretStr("...").
    """
    for header in _AUTHORIZATION_RE.finditer(text):
        start, end = header.span(1)
        yield start, end, "authorization", Severity.HIGH, not _is_placeholder(header[1])
    bare_end = 0
    for separator, field, start in _credential_fields(text):
        if separator < bare_end - 300:
            # In the middle of a long value, which is masked as a whole. Reading the
            # rest of it again for each field would take quadratic time.
            continue
        expression = end = start
        if value := _VALUE_RE.match(text, separator):
            start, end = value.span(value.lastindex)
            if value["bare"]:
                bare_end = end
        if end - start >= 8:
            code = _is_placeholder(text[start:end]) or is_stand_in(text, field, start, end)
            yield start, end, GENERIC_CREDENTIAL_NAME, Severity.MEDIUM, not code
        # A space ends the value in `TOKEN=value command`, but not in code.
        spaced = not re.match(r"=[^\s=>]", text[separator : separator + 2])
        for start, end, is_value in _strings_in_code(text, expression, spaced):
            string = text[start:end]
            if len(string) >= 8:
                reported = is_value and looks_random(string) and not _is_placeholder(string)
                yield start, end, GENERIC_CREDENTIAL_NAME, Severity.MEDIUM, reported
    for name, start, end in _option_values(text):
        if end - start >= 8:
            code = _is_placeholder(text[start:end]) or is_stand_in(text, name, start, end)
            yield start, end, GENERIC_CREDENTIAL_NAME, Severity.MEDIUM, not code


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
    for vs, ve, name, severity, reported in _credential_spans(text):
        if not reported or overlaps(vs, ve):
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
