"""Parser base types."""

from __future__ import annotations

from dataclasses import dataclass

from ..models import ToolCall


@dataclass
class ParsedCall(ToolCall):
    # Provider-reported lifecycle only. Never classify arbitrary output text.
    outcome: str = "unknown"

    def record_status(self, status: object, exit_code: object = None) -> None:
        if status in ("denied", "declined", "rejected"):
            self.outcome = "denied"
        elif status in ("error", "failed") or (type(exit_code) is int and exit_code != 0):
            self.outcome = "failed"
        elif status in ("pending", "running", "in_progress"):
            self.outcome = "pending"
        elif status == "completed" or type(exit_code) is int:
            self.outcome = "completed"
        else:
            self.outcome = "unknown"
        self.result_is_error = self.outcome in ("failed", "denied")


class ParseError(Exception):
    """Raised when a transcript file cannot be parsed at all."""
