"""ACCOUNT_PRIVILEGE_CHANGE: detect account creation and admin privilege grants."""

from __future__ import annotations

import pytest

from agent_soc.policy import Policy
from agent_soc.models import Session, ToolCall
from agent_soc.rules import RULE_INDEX, run_rules

RULE = "ACCOUNT_PRIVILEGE_CHANGE"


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
    assert meta.category == "privilege-escalation"
    assert meta.default_severity.value == "high"


@pytest.mark.parametrize(
    ("command", "matched"),
    [
        ("useradd -m backdoor", "useradd"),
        ("adduser backdoor", "adduser"),
        ("sudo useradd -m -s /bin/bash attacker", "useradd"),
        ("net user hacker Passw0rd! /add", "net_user_add"),
        ("net.exe user hacker Passw0rd! /add", "net_user_add"),
        ("New-LocalUser -Name attacker -NoPassword", "New-LocalUser"),
        ("dscl . -create /Users/attacker", "dscl_create_user"),
        ("dscl . -create /Users/attacker UserShell /bin/bash", "dscl_create_user"),
    ],
)
def test_account_creation_detected(command: str, matched: str):
    findings = scan(command)
    assert any(f.evidence.matched == matched for f in findings), findings
    finding = next(f for f in findings if f.evidence.matched == matched)
    assert finding.severity.value == "high"
    assert finding.category == "privilege-escalation"
    assert finding.evidence.location == "command"


@pytest.mark.parametrize(
    ("command", "matched"),
    [
        ("usermod -aG sudo alice", "usermod_admin_group"),
        ("usermod -aG wheel alice", "usermod_admin_group"),
        ("sudo usermod -aG sudo alice", "usermod_admin_group"),
        ("usermod -a -G sudo alice", "usermod_admin_group"),
        ("usermod --groups=sudo alice", "usermod_admin_group"),
        ("gpasswd -a alice sudo", "gpasswd_admin_group"),
        ("net localgroup administrators alice /add", "net_localgroup_add_admin"),
        ("net localgroup Administrators hacker /add", "net_localgroup_add_admin"),
        ("net.exe localgroup administrators alice /add", "net_localgroup_add_admin"),
        ("Add-LocalGroupMember -Group Administrators -Member alice", "Add-LocalGroupMember_admin"),
        ("dseditgroup -o edit -a alice admin", "dseditgroup_add_admin"),
        ("dscl . -append /Groups/admin GroupMembership alice", "dscl_append_admin_group"),
        ("visudo", "visudo"),
        ("sudo visudo", "visudo"),
    ],
)
def test_admin_privilege_grant_detected(command: str, matched: str):
    findings = scan(command)
    assert any(f.evidence.matched == matched for f in findings), findings
    finding = next(f for f in findings if f.evidence.matched == matched)
    assert finding.severity.value == "high"
    assert finding.category == "privilege-escalation"
    assert finding.evidence.excerpt


@pytest.mark.parametrize(
    "command",
    [
        # normal account inspection
        "whoami",
        "id",
        "id alice",
        "groups",
        "groups alice",
        "getent passwd alice",
        "cat /etc/passwd",
        "ls /Users",
        # net listing / non-add actions
        "net user",
        "net user alice",
        "net localgroup administrators",
        "net localgroup",
        # dscl reads
        "dscl . -read /Users/alice",
        "dscl . -list /Users",
        # non-admin group changes
        "usermod -aG docker alice",
        "usermod -s /bin/bash alice",
        "gpasswd -d alice sudo",
        "net localgroup \"Remote Desktop Users\" alice /add",
        "Add-LocalGroupMember -Group \"Remote Desktop Users\" -Member alice",
        # removals / non-grant edits
        "dseditgroup -o edit -d alice admin",
        "dscl . -delete /Users/attacker",
        # unrelated
        "grep sudo /etc/group",
        "echo useradd",
    ],
)
def test_benign_commands_not_flagged(command: str):
    assert scan(command) == []
