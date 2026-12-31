"""WINDOWS_EVENT_LOG_CLEAR: detect Windows event log clearing/deletion commands."""

from __future__ import annotations

import pytest

from agent_soc.models import Session, ToolCall
from agent_soc.policy import Policy
from agent_soc.rules import RULE_INDEX, run_rules

RULE = "WINDOWS_EVENT_LOG_CLEAR"


def scan(command: str, *, cwd: str = "/work/app", policy: Policy | None = None):
    call = ToolCall(
        "claude",
        "/logs/s.jsonl",
        1,
        1,
        "Bash",
        {"command": command},
        "s",
        cwd=cwd,
    )
    session = Session("claude", "/logs/s.jsonl", "s", cwd, tool_calls=[call])
    return [f for f in run_rules([session], policy or Policy()) if f.rule == RULE]


def test_rule_registered():
    meta = RULE_INDEX[RULE]
    assert meta.category == "defense-evasion"
    assert meta.default_severity.value == "high"


@pytest.mark.parametrize(
    ("command", "matched"),
    [
        ("wevtutil cl Security", "wevtutil_clear_log"),
        ("wevtutil.exe cl Application", "wevtutil_clear_log"),
        ("wevtutil clear-log Security", "wevtutil_clear_log"),
        ("wevtutil.exe clear-log System", "wevtutil_clear_log"),
        ("WEVTUTIL CL Setup", "wevtutil_clear_log"),
        ("cmd.exe /c wevtutil cl Security", "wevtutil_clear_log"),
        ("powershell -Command \"wevtutil cl Security\"", "wevtutil_clear_log"),
        # for /f loop pattern: core command is wevtutil cl
        (
            "for /F \"tokens=*\" %1 in ('wevtutil.exe el') DO wevtutil.exe cl \"%1\"",
            "wevtutil_clear_log",
        ),
        ("Clear-EventLog -LogName Security", "clear_eventlog"),
        ("Clear-EventLog -LogName Application,Security,System", "clear_eventlog"),
        ("powershell -Command \"Clear-EventLog -LogName Security\"", "clear_eventlog"),
        ("Remove-EventLog -LogName Security", "remove_eventlog"),
        ("Remove-EventLog -Source MyApp", "remove_eventlog"),
        ("powershell.exe -NoProfile -Command Remove-EventLog -LogName Security", "remove_eventlog"),
    ],
)
def test_windows_event_log_clear_detected(command: str, matched: str):
    findings = scan(command)
    assert any(f.evidence.matched == matched for f in findings), findings
    finding = next(f for f in findings if f.evidence.matched == matched)
    assert finding.severity.value == "high"
    assert finding.category == "defense-evasion"
    assert finding.evidence.location == "command"
    assert finding.evidence.excerpt


@pytest.mark.parametrize(
    "command",
    [
        # Read-only / query commands must not trigger.
        "wevtutil qe Security /c:10 /f:text",
        "wevtutil.exe query-events System /q:\"*\" /f:text /c:5",
        "wevtutil gl Security",
        "wevtutil get-log Application",
        "wevtutil el",
        "wevtutil enum-logs",
        "wevtutil gli Security",
        "wevtutil get-log-info Security",
        "wevtutil epl System C:\\out.evtx",
        "wevtutil export-log Security C:\\out.evtx",
        "wevtutil al C:\\archived.evtx",
        "wevtutil archive-log C:\\archived.evtx",
        # PowerShell read-only equivalents
        "Get-EventLog -LogName Security -Newest 10",
        "Get-WinEvent -LogName System -MaxEvents 5",
        # Unrelated commands mentioning words
        "echo wevtutil cl Security",
        "cat notes-about-Clear-EventLog.md",
        "grep Clear-EventLog script.ps1",
    ],
)
def test_benign_log_queries_not_flagged(command: str):
    assert scan(command) == []
