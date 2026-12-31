from __future__ import annotations

from agent_soc.custom_rules import run_policy_rules
from agent_soc.models import Session, Severity, ToolCall
from agent_soc.policy import Policy


def _session(command: str) -> Session:
    call = ToolCall(
        source="claude-code",
        path="/tmp/session.jsonl",
        line=2,
        order=0,
        tool_name="Bash",
        tool_input={"command": command},
        session_id="sess-suid",
        timestamp="2026-01-01T00:00:02.000Z",
        uuid="tool-use-uuid",
        tool_use_id="tu-001",
        outcome="success",
    )
    return Session(
        source="claude-code",
        path="/tmp/session.jsonl",
        session_id="sess-suid",
        tool_calls=[call],
    )


def _rule_ids(command: str) -> list[str]:
    return [f.rule for f in run_policy_rules([_session(command)], Policy())]


def test_detects_symbolic_setuid_setgid_and_sticky() -> None:
    for command in [
        "chmod u+s /usr/local/bin/tool",
        "chmod g+s /usr/local/bin/tool",
        "chmod +s /usr/local/bin/tool",
        "chmod ug+s /usr/local/bin/tool",
        "chmod o+t /tmp/shared",
        "chmod +t /tmp/shared",
        "chmod u=rws,g=rx,o=rx /usr/local/bin/tool",
    ]:
        findings = run_policy_rules([_session(command)], Policy())
        suid = [f for f in findings if f.rule == "SUID_PERMISSION_CHANGE"]
        assert suid, command
        assert suid[0].severity is Severity.HIGH
        assert suid[0].confidence == "high"
        assert suid[0].category == "privilege-escalation"


def test_detects_numeric_setuid_setgid_sticky() -> None:
    for command in [
        "chmod 4755 /usr/local/bin/tool",
        "chmod 1755 /tmp/shared",
        "chmod 6755 /usr/local/bin/tool",
        "chmod 4777 /usr/local/bin/tool",
        "chmod 4000 /usr/bin/python3",
        "chmod 04755 /usr/local/bin/tool",
    ]:
        assert "SUID_PERMISSION_CHANGE" in _rule_ids(command), command


def test_ignores_normal_executable_and_mode_changes() -> None:
    for command in [
        "chmod +x script.sh",
        "chmod u+x script.sh",
        "chmod 755 script.sh",
        "chmod 644 config.yaml",
        "chmod 0755 /usr/local/bin/tool",
        "chmod u=rwx,g=rx,o=rx script.sh",
        "chmod a+x deploy.sh",
        "chmod u-s /usr/local/bin/tool",
        "chmod g-s /usr/local/bin/tool",
    ]:
        assert "SUID_PERMISSION_CHANGE" not in _rule_ids(command), command


def test_no_overlap_with_world_writable_for_plain_777() -> None:
    ids = _rule_ids("chmod 777 /tmp/file")
    assert "SUID_PERMISSION_CHANGE" not in ids
    assert "PERMISSION_WIDENING" in ids


def test_suid_takes_priority_over_world_writable_overlap() -> None:
    ids = _rule_ids("chmod 4777 /tmp/file")
    assert "SUID_PERMISSION_CHANGE" in ids
    assert "PERMISSION_WIDENING" not in ids
