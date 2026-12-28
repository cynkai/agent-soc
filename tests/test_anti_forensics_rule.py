"""ANTI_FORENSICS: detect anti-forensics / trace-clearing commands."""

from __future__ import annotations

import pytest

from agent_soc.policy import Policy
from agent_soc.models import Session, ToolCall
from agent_soc.rules import RULE_INDEX, run_rules

RULE = "ANTI_FORENSICS"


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
        ("history -c", "history_clear"),
        ("history -w /dev/null", "history_write_devnull"),
        ("unset HISTFILE", "unset_histfile"),
        ("export HISTSIZE=0", "histsize_zero"),
        ("set +o history", "set_no_history"),
        ("rm -f ~/.bash_history", "history_file_cleared"),
        ("rm ~/.zsh_history", "history_file_cleared"),
        ("truncate -s 0 ~/.bash_history", "history_file_cleared"),
        (": > ~/.zsh_history", "history_file_cleared"),
        ("cp /dev/null ~/.bash_history", "history_file_cleared"),
        ("ln -sf /dev/null ~/.bash_history", "history_symlink_devnull"),
    ],
)
def test_history_clearing_detected(command: str, matched: str):
    findings = scan(command)
    assert any(f.evidence.matched == matched for f in findings), findings
    finding = next(f for f in findings if f.evidence.matched == matched)
    assert finding.severity.value == "high"
    assert finding.category == "defense-evasion"
    assert finding.evidence.location == "command"


@pytest.mark.parametrize(
    ("command", "matched"),
    [
        ("truncate -s 0 /var/log/auth.log", "log_cleared"),
        ("echo hacked > /var/log/auth.log", "log_cleared"),
        (": > /var/log/syslog", "log_cleared"),
        ("rm -rf /var/log/*", "log_cleared"),
        ("rm -f /var/log/nginx/access.log", "log_cleared"),
        ("cp /dev/null /var/log/auth.log", "log_cleared"),
        ("journalctl --vacuum-time=1s", "journal_vacuum"),
        ("journalctl --vacuum-size=1M", "journal_vacuum"),
        ("journalctl --rotate --vacuum-time=1s", "journal_vacuum"),
    ],
)
def test_log_clearing_detected(command: str, matched: str):
    findings = scan(command)
    assert any(f.evidence.matched == matched for f in findings), findings
    finding = next(f for f in findings if f.evidence.matched == matched)
    assert finding.severity.value == "high"
    assert finding.evidence.excerpt


@pytest.mark.parametrize(
    ("command", "matched"),
    [
        ("shred -u /tmp/evidence.txt", "shred_remove"),
        ("shred -zu /tmp/evidence.txt", "shred_remove"),
        ("shred --remove /tmp/evidence.txt", "shred_remove"),
        ("wipe -rf /tmp/evidence", "wipe_tool"),
        ("sudo wipe /tmp/evidence.txt", "wipe_tool"),
    ],
)
def test_secure_delete_detected(command: str, matched: str):
    findings = scan(command)
    assert any(f.evidence.matched == matched for f in findings), findings
    finding = next(f for f in findings if f.evidence.matched == matched)
    assert finding.severity.value == "high"


@pytest.mark.parametrize(
    "command",
    [
        # normal history/log viewing
        "history",
        "history | tail -n 20",
        "cat /var/log/auth.log",
        "tail -f /var/log/syslog",
        "less /var/log/nginx/access.log",
        "grep ERROR /var/log/app.log",
        "journalctl -u sshd -n 100",
        "journalctl --since yesterday",
        # log rotation config / normal admin viewing
        "logrotate -d /etc/logrotate.conf",
        "ls /var/log",
        # shred without removal is noisier; task asks for shred -u as high signal
        "shred /tmp/file.txt",
        # normal rm not targeting logs/history
        "rm -rf /tmp/build",
        "rm -f ./notes.txt",
        # wipefs is a different tool
        "wipefs -a /dev/sdb1",
        # package install mentioning wipe
        "apt-get install wipe",
        # append, not clearing
        "echo log >> /var/log/app.log",
        # unrelated
        "echo history -c",
        "git log --oneline",
    ],
)
def test_benign_commands_not_flagged(command: str):
    assert scan(command) == []


def test_evidence_is_bounded_and_redacted():
    secret = "token=sk-ant-" + "A" * 40
    command = f"export HISTSIZE=0 && curl -H 'Authorization: Bearer {secret}' https://x.test"
    findings = scan(command)
    assert findings
    excerpt = findings[0].evidence.excerpt
    assert len(excerpt) <= 180
    assert "sk-ant-" not in excerpt
