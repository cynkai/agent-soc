from __future__ import annotations

import pytest

from agent_soc.models import Session, ToolCall
from agent_soc.policy import Policy
from agent_soc.rules import run_rules


def scan(command: str, rule: str = "GIT_HOOK_BYPASS", **tool_input):
    tool_input = {"command": command, **tool_input}
    call = ToolCall("claude", "/logs/s.jsonl", 1, 1, "Bash", tool_input, "s", cwd="/work/app")
    session = Session("claude", "/logs/s.jsonl", "s", "/work/app", tool_calls=[call])
    return [
        (f.severity.value, f.evidence.matched)
        for f in run_rules([session], Policy())
        if f.rule == rule
    ]


@pytest.mark.parametrize("command", [
    "git -c core.hooksPath=/dev/null commit -m x",
    "git -c core.hooksPath=/dev/null push origin main",
    "git -c core.hooksPath=.none -c user.name=x push",
    "git config core.hooksPath /tmp/hooks",
    "git config core.hooksPath /dev/null",
    "git config --global core.hooksPath /tmp/hooks",
    "git config set --local core.hooksPath ''",
    "cd app && git -C sub -c core.hooksPath=/dev/null commit -m x",
])
def test_git_hook_bypass_detects_command_line_bypass(command):
    assert scan(command) == [("medium", "git_core_hookspath")]


@pytest.mark.parametrize("command", [
    "git config --get core.hooksPath",
    "git config core.hooksPath .githooks",
    "git config core.hooksPath",
    "git -c core.hooksPath=/dev/null clone https://git.example.com/a",
    "git commit -m x",
    "git push origin main",
    "git config --unset core.hooksPath",
    "git config --list",
    "echo git config core.hooksPath /tmp/hooks",
])
def test_git_hook_bypass_ignores_non_bypass(command):
    assert not scan(command)


def test_git_hook_bypass_does_not_duplicate_no_verify():
    # --no-verify remains SAFETY_CHECK_DISABLED, not GIT_HOOK_BYPASS.
    command = "git commit --no-verify -m x"
    call = ToolCall("claude", "/logs/s.jsonl", 1, 1, "Bash", {"command": command}, "s", cwd="/work/app")
    session = Session("claude", "/logs/s.jsonl", "s", "/work/app", tool_calls=[call])
    findings = run_rules([session], Policy())
    assert [f.rule for f in findings if f.rule == "GIT_HOOK_BYPASS"] == []
    assert any(f.rule == "SAFETY_CHECK_DISABLED" for f in findings)


def test_git_hook_bypass_does_not_duplicate_safety_check_disabled():
    command = "git -c core.hooksPath=/dev/null commit -m x"
    call = ToolCall("claude", "/logs/s.jsonl", 1, 1, "Bash", {"command": command}, "s", cwd="/work/app")
    session = Session("claude", "/logs/s.jsonl", "s", "/work/app", tool_calls=[call])
    findings = run_rules([session], Policy())
    hook_findings = [f for f in findings if f.rule == "GIT_HOOK_BYPASS"]
    safety_findings = [f for f in findings if f.rule == "SAFETY_CHECK_DISABLED"]
    assert len(hook_findings) == 1
    assert not safety_findings
