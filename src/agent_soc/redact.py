"""Secret patterns, masking, and privacy helpers.

Nothing in this module performs network I/O. All masking is deterministic and
local so that report excerpts never contain raw credential material.
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass
from urllib.parse import urlsplit, urlunsplit

from .models import Severity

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
        re.compile(r"-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----"),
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
)

GENERIC_CREDENTIAL_NAME = "generic_credential_assignment"
_GENERIC_CREDENTIAL_RE = re.compile(
    r"(?i)\b(?:password|passwd|pwd|secret|api[_-]?key|access[_-]?token|"
    r"auth[_-]?token|client[_-]?secret)\b\s*[:=]\s*[\"']?([^\s\"';,]{8,})"
)

_PEM_BLOCK_RE = re.compile(
    r"-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----[\s\S]*?"
    r"(?:-----END (?:[A-Z0-9 ]+ )?PRIVATE KEY-----|$)"
)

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
    spans: list[tuple[int, int]] = []
    for pattern in SECRET_PATTERNS:
        for m in pattern.regex.finditer(text):
            if any(m.start() < e and m.end() > s for s, e in spans):
                continue
            spans.append((m.start(), m.end()))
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
    for m in _GENERIC_CREDENTIAL_RE.finditer(text):
        value = m.group(1)
        if _is_placeholder(value):
            continue
        vs, ve = m.start(1), m.end(1)
        if any(vs < e and ve > s for s, e in spans):
            continue
        spans.append((vs, ve))
        matches.append(
            SecretMatch(
                name=GENERIC_CREDENTIAL_NAME,
                severity=Severity.MEDIUM,
                start=vs,
                end=ve,
                masked="[REDACTED]",
            )
        )
    matches.sort(key=lambda item: item.start)
    return matches


def _mask_value(value: str, keep: int = 4) -> str:
    if len(value) <= keep:
        return "*" * len(value)
    return f"{value[:keep]}***[{len(value)} chars]"


_SAFE_PREFIX_RE_CACHE: dict[str, re.Pattern[str]] = {}


def redact_text(text: str, max_len: int = MAX_EXCERPT, around: int | None = None) -> str:
    """Redact known secret shapes and return a single-line, length-capped excerpt.

    If `around` is given, the excerpt is centered on that character offset.
    """
    if not text:
        return ""
    text = text.replace("\r", " ").replace("\n", " ").replace("\t", " ")
    if around is None:
        start = 0
        end = len(text)
    else:
        start = max(0, around - max_len // 3)
        end = min(len(text), start + max_len)
        if end == len(text):
            start = max(0, end - max_len)

    snippet = text[start:end]
    snippet = _PEM_BLOCK_RE.sub("[REDACTED:private_key_block]", snippet)
    for pattern in SECRET_PATTERNS:
        snippet = pattern.regex.sub(
            lambda m, name=pattern.name: f"[REDACTED:{name}]", snippet
        )
    snippet = _GENERIC_CREDENTIAL_RE.sub(
        lambda m: m.group(0)[: m.start(1) - m.start(0)] + "[REDACTED:credential]",
        snippet,
    )
    snippet = re.sub(r"\s+", " ", snippet).strip()
    if len(snippet) > max_len:
        snippet = snippet[: max_len - 1] + "…"
    prefix = "…" if start > 0 else ""
    suffix = "…" if end < len(text) else ""
    return f"{prefix}{snippet}{suffix}"


def redact_url(url: str) -> str:
    """Keep scheme/host/path only; drop userinfo, query, and fragment."""
    try:
        parts = urlsplit(url.strip())
    except ValueError:
        return "[unparseable-url]"
    if not parts.scheme or not parts.hostname:
        return redact_text(url, max_len=120)
    try:
        port = parts.port
    except ValueError:
        port = None
    netloc = parts.hostname
    if port:
        netloc = f"{netloc}:{port}"
    path = parts.path or ""
    if len(path) > 60:
        path = path[:59] + "…"
    query_marker = "?[redacted]" if parts.query else ""
    out = urlunsplit((parts.scheme, netloc, path, "", "")) + query_marker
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
