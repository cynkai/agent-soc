"""Parser base types."""

from __future__ import annotations

from dataclasses import dataclass

from ..models import Session, ToolCall


@dataclass
class ParsedCall(ToolCall):
    # Provider-reported lifecycle only. Never classify arbitrary output text.
    outcome: str = "unknown"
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
        if type(exit_code) is int:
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


def retain_output(session: Session, sid: str | None, line: int, text: str) -> None:
    """Keep output-only evidence scannable without assigning it to an attempt."""
    if text:
        session.tool_calls.append(ParsedCall(
            session.source, session.path, line, len(session.tool_calls) + 1,
            "UnattributedResult", {}, session_id=sid, result_text=text, result_line=line,
        ))


class ParseError(Exception):
    """Raised when a transcript file cannot be parsed at all."""
