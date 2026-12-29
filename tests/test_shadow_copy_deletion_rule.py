"""SHADOW_COPY_DELETION: detect shadow copy / backup deletion and recovery disablement."""

from __future__ import annotations

import pytest

from agent_soc.models import Session, ToolCall
from agent_soc.policy import Policy
from agent_soc.rules import RULE_INDEX, run_rules

RULE = "SHADOW_COPY_DELETION"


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
        ("vssadmin delete shadows /all /quiet", "vssadmin_delete_shadows"),
        ("vssadmin.exe delete shadows /for=C: /quiet", "vssadmin_delete_shadows"),
        ("wmic shadowcopy delete", "wmic_shadowcopy_delete"),
        ("wmic.exe shadowcopy delete /nointeractive", "wmic_shadowcopy_delete"),
        ("wbadmin delete catalog -quiet", "wbadmin_delete_catalog"),
        ("wbadmin delete backup -keepVersions:0 -quiet", "wbadmin_delete_backup"),
        ("wbadmin delete systemstatebackup -keepVersions:0", "wbadmin_delete_systemstatebackup"),
        ("bcdedit /set {default} recoveryenabled no", "bcdedit_recoveryenabled_no"),
        ("bcdedit.exe /set {default} bootstatuspolicy ignoreallfailures", "bcdedit_ignoreallfailures"),
        ("bcdedit /set {current} recoveryenabled No", "bcdedit_recoveryenabled_no"),
        ("diskshadow /delete", "diskshadow_delete"),
        ("diskshadow delete shadows", "diskshadow_delete"),
        ("cmd.exe /c vssadmin delete shadows /all /quiet", "vssadmin_delete_shadows"),
    ],
)
def test_shadow_copy_deletion_detected(command: str, matched: str):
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
        # Read-only / inventory commands must not trigger.
        "vssadmin list shadows",
        "vssadmin list shadowstorage",
        "vssadmin list writers",
        "wmic shadowcopy get /format:list",
        "wmic shadowcopy list brief",
        "wbadmin get versions",
        "wbadmin get status",
        "wbadmin start backup -backupTarget:D:",
        "bcdedit /enum",
        "bcdedit /enum {default}",
        "bcdedit /set {default} recoveryenabled yes",
        "bcdedit /set {default} bootstatuspolicy displayallfailures",
        "diskshadow /l C:\\shadow.log",
        "diskshadow /s script.txt",
        # unrelated commands mentioning words
        "echo delete shadows",
        "cat notes-about-vssadmin-delete-shadows.txt",
    ],
)
def test_benign_queries_not_flagged(command: str):
    assert scan(command) == []
