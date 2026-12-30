"""Core data models shared by parsers, rules, and reporters."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any


# Human names for the agent transcripts and input sources.
AGENT_LABELS = {
    "claude-code": "Claude Code",
    "codex": "Codex",
    "gemini": "Gemini CLI",
    "copilot": "Copilot CLI",
    "opencode": "OpenCode",
    "cline": "Cline or Roo Code",
    "all": "Claude Code, Codex, OpenCode, Gemini CLI, Copilot CLI, or Cline",
}


def agent_label(source: str) -> str:
    """Return a human agent name for a transcript source id."""
    return AGENT_LABELS.get(source, source)


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"

    @property
    def rank(self) -> int:
        return {
            "critical": 4,
            "high": 3,
            "medium": 2,
            "low": 1,
            "info": 0,
        }[self.value]

    @classmethod
    def parse(cls, value: str) -> "Severity":
        try:
            return cls(str(value).strip().lower())
        except ValueError as exc:  # pragma: no cover - defensive
            raise ValueError(f"unknown severity: {value!r}") from exc


@dataclass(slots=True)
class ToolCall:
    """One tool invocation found in a transcript, with its result when available.

    Slotted to keep millions of calls compact in memory.
    """

    source: str
    path: str
    line: int
    order: int
    tool_name: str
    tool_input: dict[str, Any]
    session_id: str | None = None
    timestamp: str | None = None
    uuid: str | None = None
    cwd: str | None = None
    tool_use_id: str | None = None
    result_text: str = ""
    result_line: int | None = None
    result_timestamp: str | None = None
    result_uuid: str | None = None
    result_is_error: bool = False
    outcome: str = "unknown"
    # Copied from another session's history; that session has the original.
    inherited: bool = False


@dataclass(slots=True)
class Message:
    """A user or agent message from a transcript, with its text."""

    source: str
    path: str
    line: int
    role: str
    text: str
    timestamp: str | None = None


@dataclass(slots=True)
class Session:
    """A parsed agent session (one transcript file)."""

    source: str
    path: str
    session_id: str | None = None
    cwd: str | None = None
    started_at: str | None = None
    ended_at: str | None = None
    event_count: int = 0
    tool_calls: list[ToolCall] = field(default_factory=list)
    messages: list[Message] = field(default_factory=list)
    parse_warnings: list[str] = field(default_factory=list)


@dataclass(slots=True)
class Evidence:
    """Where a finding was observed. Excerpts must already be redacted."""

    path: str
    line: int
    location: str
    source: str | None = None
    tool: str | None = None
    timestamp: str | None = None
    event_uuid: str | None = None
    tool_use_id: str | None = None
    session_id: str | None = None
    excerpt: str = ""
    matched: str | None = None

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "transcript": self.path,
            "line": self.line,
            "location": self.location,
        }
        if self.source:
            out["source"] = self.source
        if self.tool:
            out["tool"] = self.tool
        if self.session_id:
            out["session_id"] = self.session_id
        if self.timestamp:
            out["timestamp"] = self.timestamp
        if self.event_uuid:
            out["event_uuid"] = self.event_uuid
        if self.tool_use_id:
            out["tool_use_id"] = self.tool_use_id
        if self.matched:
            out["matched"] = self.matched
        out["excerpt"] = self.excerpt
        return out


@dataclass(slots=True)
class Finding:
    rule: str
    severity: Severity
    category: str
    title: str
    description: str
    evidence: Evidence
    remediation: str = ""
    confidence: str = "medium"
    related: list[Evidence] = field(default_factory=list)
    finding_id: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.finding_id,
            "rule": self.rule,
            "severity": self.severity.value,
            "category": self.category,
            "confidence": self.confidence,
            "title": self.title,
            "description": self.description,
            "evidence": self.evidence.to_dict(),
            "related_evidence": [item.to_dict() for item in self.related],
            "remediation": self.remediation,
        }
