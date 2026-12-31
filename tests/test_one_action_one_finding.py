from __future__ import annotations

from agent_soc.models import Session, ToolCall
from agent_soc.policy import Policy
from agent_soc.rules import run_rules


def _session(command: str) -> Session:
    return Session(
        source="claude-code",
        path="/tmp/s.jsonl",
        session_id="s1",
        tool_calls=[
            ToolCall(
                source="claude-code",
                path="/tmp/s.jsonl",
                line=1,
                order=1,
                tool_name="Bash",
                tool_input={"command": command},
                session_id="s1",
                timestamp="2026-01-01T00:00:00Z",
            )
        ],
    )


def _rule_ids(command: str) -> list[str]:
    return [f.rule for f in run_rules([_session(command)], Policy())]


def test_history_clear_reports_one_rule() -> None:
    assert _rule_ids("history -c") == ["ANTI_FORENSICS"]


def test_wevtutil_clear_reports_one_rule() -> None:
    assert _rule_ids("wevtutil cl System") == ["WINDOWS_EVENT_LOG_CLEAR"]


def test_vssadmin_delete_shadows_reports_one_rule() -> None:
    assert _rule_ids("vssadmin delete shadows /all") == ["SHADOW_COPY_DELETION"]
