"""Parser base types."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import re

from ..models import Session, ToolCall

_ISO_FRAC_RE = re.compile(r"^(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2})\.(\d+)(.*)$")


@dataclass(slots=True)
class ParsedCall(ToolCall):
    # Provider-reported lifecycle only. Never classify arbitrary output text.
    ambiguous: bool = False

    def invalidate(self) -> None:
        self.ambiguous = True
        self.outcome = "unknown"
        self.result_is_error = False

    def record_status(self, status: object, exit_code: object = None) -> None:
        if self.ambiguous:
            return
        if status in ("denied", "declined", "rejected"):
            reported = "denied"
        elif status in ("error", "failed"):
            reported = "failed"
        elif status in ("pending", "running", "in_progress"):
            reported = "pending"
        elif status == "completed":
            reported = "completed"
        else:
            reported = "unknown"
        # Codex gives a declined command, which never ran, exit code -1.
        if type(exit_code) is int and not (reported == "denied" and exit_code == -1):
            exited = "completed" if exit_code == 0 else "failed"
            if reported not in ("unknown", exited):
                self.invalidate()
                return
            reported = exited
        if reported == "unknown":
            return
        if self.outcome not in ("unknown", "pending", reported):
            self.invalidate()
            return
        self.outcome = reported
        self.result_is_error = self.outcome in ("failed", "denied")


class CallIndex:
    """Join only unique, nonblank IDs within a session."""

    def __init__(self) -> None:
        self.calls: dict[tuple[str | None, str], ParsedCall | None] = {}

    def add(self, sid: str | None, key: str | None, call: ParsedCall | None) -> None:
        if not key or not key.strip():
            return
        pair = (sid, key)
        if pair in self.calls:
            previous = self.calls[pair]
            if previous:
                previous.invalidate()
            if call:
                call.invalidate()
            call = None
        self.calls[pair] = call

    def get(self, sid: str | None, key: str | None) -> ParsedCall | None:
        return self.calls.get((sid, key)) if key else None

    def blocked(self, sid: str | None, key: str | None) -> bool:
        return bool(key and (sid, key) in self.calls and self.calls[sid, key] is None)


class StringPool:
    """Reuse one object per repeated metadata string within a single parse.

    JSON decoding creates a fresh string for every occurrence, so a transcript
    with 500k calls retains 500k copies of the same session id, cwd, source and
    tool name. Pooling them keeps large sessions proportionally smaller. Only
    call this for values known to repeat; a pool entry costs memory of its own.
    """

    __slots__ = ("_values",)

    def __init__(self) -> None:
        self._values: dict[str, str] = {}

    def __call__(self, value: str | None) -> str | None:
        if value is None:
            return None
        existing = self._values.get(value)
        if existing is not None:
            return existing
        self._values[value] = value
        return value


def retain_output(session: Session, sid: str | None, line: int, text: str) -> None:
    """Keep output-only evidence scannable without assigning it to an attempt."""
    if text:
        session.tool_calls.append(ParsedCall(
            session.source, session.path, line, len(session.tool_calls) + 1,
            "UnattributedResult", {}, session_id=sid, result_text=text, result_line=line,
        ))


def parse_timestamp(value: object) -> datetime | None:
    """Parse a timestamp from common transcript formats.

    Accepts ISO-8601 strings with Z, explicit offsets, naive times, fractional
    seconds, or a space separator, and epoch seconds/milliseconds as numbers or
    digit strings. Returns an aware UTC datetime, or None when unparseable.
    """
    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, (int, float)):
        seconds = float(value)
        if abs(seconds) >= 1_000_000_000_000:
            seconds = seconds / 1000.0
        try:
            return datetime.fromtimestamp(seconds, tz=timezone.utc)
        except (OverflowError, OSError, ValueError):
            return None
    if not isinstance(value, str):
        return None
    text = value.strip()
    if not text:
        return None
    if text.lstrip("-").isdigit():
        try:
            return parse_timestamp(int(text))
        except (ValueError, OverflowError):
            return None
    normalized = text[:-1] + "+00:00" if text.endswith(("Z", "z")) else text
    if "T" not in normalized and " " in normalized:
        normalized = normalized.replace(" ", "T", 1)
    # Python 3.10 fromisoformat only accepts 3 or 6 fractional digits.
    frac_match = _ISO_FRAC_RE.match(normalized)
    if frac_match:
        head, frac, tail = frac_match.groups()
        normalized = f"{head}.{(frac + '000000')[:6]}{tail}"
    try:
        dt = datetime.fromisoformat(normalized)
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    try:
        return dt.astimezone(timezone.utc)
    except (OverflowError, OSError, ValueError):
        return None


def timestamp_sort_key(value: object) -> tuple[int, float, str]:
    """Deterministic key for mixed timestamp formats.

    Parseable timestamps sort by instant; unparseable/non-empty values sort after
    parseable ones but before missing values, preserving a stable string tie-break.
    """
    dt = parse_timestamp(value)
    if dt is not None:
        return (0, dt.timestamp(), "")
    if isinstance(value, str) and value.strip():
        return (1, 0.0, value)
    return (2, 0.0, "")


class ParseError(Exception):
    """Raised when a transcript file cannot be parsed at all."""
