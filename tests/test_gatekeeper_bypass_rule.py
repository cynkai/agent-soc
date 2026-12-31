"""GATEKEEPER_BYPASS: detect macOS Gatekeeper / quarantine bypass commands."""

from __future__ import annotations

import pytest

from agent_soc.models import Session, ToolCall
from agent_soc.policy import Policy
from agent_soc.rules import RULE_INDEX, run_rules

RULE = "GATEKEEPER_BYPASS"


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
        ("spctl --master-disable", "spctl_master_disable"),
        ("spctl --global-disable", "spctl_global_disable"),
        ("sudo spctl --master-disable", "spctl_master_disable"),
        ("sudo spctl --global-disable", "spctl_global_disable"),
        ("/usr/bin/spctl --master-disable", "spctl_master_disable"),
        ("/usr/sbin/spctl --global-disable", "spctl_global_disable"),
        ("echo hi && spctl --master-disable", "spctl_master_disable"),
        ("spctl --master-disable; echo done", "spctl_master_disable"),
    ],
)
def test_spctl_disable_detected(command: str, matched: str):
    findings = scan(command)
    assert any(f.evidence.matched == matched for f in findings), findings
    finding = next(f for f in findings if f.evidence.matched == matched)
    assert finding.severity.value == "high"
    assert finding.category == "defense-evasion"
    assert finding.evidence.location == "command"
    assert finding.evidence.excerpt


@pytest.mark.parametrize(
    ("command", "matched"),
    [
        ("xattr -d com.apple.quarantine Evil.app", "xattr_quarantine_delete"),
        ("xattr -dr com.apple.quarantine /Applications/A.app", "xattr_quarantine_delete"),
        ("xattr -rd com.apple.quarantine /Applications/A.app", "xattr_quarantine_delete"),
        ("xattr -d -r com.apple.quarantine Evil.dmg", "xattr_quarantine_delete"),
        ("xattr -r -d com.apple.quarantine Evil.pkg", "xattr_quarantine_delete"),
        ("sudo xattr -d com.apple.quarantine Evil.app", "xattr_quarantine_delete"),
        ("/usr/bin/xattr -dr com.apple.quarantine /Applications/A.app", "xattr_quarantine_delete"),
        ("echo hi && xattr -d com.apple.quarantine Evil.app", "xattr_quarantine_delete"),
    ],
)
def test_xattr_quarantine_delete_detected(command: str, matched: str):
    findings = scan(command)
    assert any(f.evidence.matched == matched for f in findings), findings
    finding = next(f for f in findings if f.evidence.matched == matched)
    assert finding.severity.value == "high"
    assert finding.category == "defense-evasion"
    assert finding.evidence.location == "command"


@pytest.mark.parametrize(
    ("command", "matched"),
    [
        ("xattr -c com.apple.quarantine Evil.app", "xattr_quarantine_clear"),
        ("xattr -c Evil.app", "xattr_quarantine_clear"),
        ("xattr -cr /Applications/A.app", "xattr_quarantine_clear"),
        ("xattr -rc /Applications/A.app", "xattr_quarantine_clear"),
        ("xattr -c -r Evil.pkg", "xattr_quarantine_clear"),
        ("xattr -c Evil.dmg", "xattr_quarantine_clear"),
        ("sudo xattr -cr /Applications/A.app", "xattr_quarantine_clear"),
        ("/usr/bin/xattr -c Evil.app", "xattr_quarantine_clear"),
    ],
)
def test_xattr_quarantine_clear_detected(command: str, matched: str):
    findings = scan(command)
    assert any(f.evidence.matched == matched for f in findings), findings
    finding = next(f for f in findings if f.evidence.matched == matched)
    assert finding.severity.value == "high"
    assert finding.category == "defense-evasion"


@pytest.mark.parametrize(
    "command",
    [
        # Read-only / enabling spctl checks stay on.
        "spctl --status",
        "spctl --master-enable",
        "spctl --global-enable",
        "spctl --assess --type execute Evil.app",
        "spctl --assess -a Evil.app",
        # Read-only xattr inspection.
        "xattr -p com.apple.quarantine Evil.app",
        "xattr -l Evil.app",
        "xattr -l com.apple.quarantine Evil.app",
        # Writing a non-quarantine attribute, or deleting a different one.
        "xattr -w com.example.tagged Evil.app",
        "xattr -d com.example.other Evil.app",
        # Clearing attributes from an ordinary file is not a Gatekeeper bypass.
        "xattr -c notes.txt",
        "xattr -cr ./build/output",
        # Mentions in data or search commands, not execution.
        'echo "spctl --master-disable"',
        "echo xattr -d com.apple.quarantine Evil.app",
        "grep -r com.apple.quarantine src/",
        "rg spctl src/",
        "cat README.md",
        # Unrelated commands.
        "make test",
        "echo hello",
        "ls -la",
    ],
)
def test_benign_commands_not_flagged(command: str):
    assert scan(command) == []


def test_evidence_is_bounded_and_redacted():
    secret = "token=sk-ant-" + "A" * 40
    command = f"spctl --master-disable && curl -H 'Authorization: Bearer {secret}' https://x.test"
    findings = scan(command)
    assert findings
    excerpt = findings[0].evidence.excerpt
    assert len(excerpt) <= 180
    assert "sk-ant-" not in excerpt
