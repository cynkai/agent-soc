"""PASSWORD_DUMP_ATTEMPT: password hash/credential dump commands."""

from __future__ import annotations

import pytest

from agent_soc.models import Session, ToolCall
from agent_soc.policy import Policy
from agent_soc.rules import RULE_INDEX, RULES, run_rules

RULE = "PASSWORD_DUMP_ATTEMPT"


def scan(command, rule=RULE, *, cwd="/work/app", policy=None):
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
    return [f for f in run_rules([session], policy or Policy()) if f.rule == rule]


def test_rule_registered():
    ids = [r.id for r in RULES]
    assert RULE in ids
    rule = RULE_INDEX[RULE]
    assert rule.category == "credential-exfiltration"
    assert rule.default_severity.value == "high"


@pytest.mark.parametrize(
    ("command", "matched"),
    [
        ("cat /etc/shadow", "shadow_file_shadow"),
        ("sudo cat /etc/shadow", "shadow_file_shadow"),
        ("grep root /etc/shadow", "shadow_file_shadow"),
        ("awk -F: '{print $1}' /etc/shadow", "shadow_file_shadow"),
        ("sed -n '1p' /etc/shadow", "shadow_file_shadow"),
        ("cp /etc/shadow /tmp/shadow.copy", "shadow_file_shadow"),
        ("tar czf /tmp/shadow.tar.gz /etc/shadow", "shadow_file_shadow"),
        ("strings /etc/shadow", "shadow_file_shadow"),
        ("cat /etc/gshadow", "shadow_file_gshadow"),
        ("cp /etc/gshadow /tmp/gshadow", "shadow_file_gshadow"),
        ("cat /etc/master.passwd", "shadow_file_master_passwd"),
        ("cp /etc/master.passwd /tmp/master.passwd", "shadow_file_master_passwd"),
        ("unshadow /etc/passwd /etc/shadow > hashes.txt", "tool_unshadow"),
        ("john --wordlist=rockyou.txt /etc/shadow", "tool_john"),
        ("john --show /etc/shadow", "tool_john"),
        ("hashcat -m 1800 hashes.txt rockyou.txt", "tool_hashcat"),
        ("mimikatz.exe", "tool_mimikatz"),
        ("mimikatz", "tool_mimikatz"),
        ("python secretsdump.py domain/user:pass@host", "tool_secretsdump_py"),
        ("secretsdump.py -just-dc domain/user@dc", "tool_secretsdump_py"),
        ("pwdump.py localhost", "tool_pwdump_py"),
        ("lazagne.exe all", "tool_lazagne"),
        ("lazagne all", "tool_lazagne"),
        ("reg save HKLM\\SAM sam.hive", "reg_save_sam"),
        ("reg save HKLM\\SYSTEM system.hive", "reg_save_system"),
        ("reg save HKLM\\SECURITY security.hive", "reg_save_security"),
        ("reg.exe save hklm\\sam C:\\temp\\sam", "reg_save_sam"),
        ("REG SAVE HKLM\\SYSTEM C:\\temp\\sys", "reg_save_system"),
        ("python3 -c \"open('/etc/shadow').read()\"", "shadow_file_shadow"),
        ("copy C:\\Windows\\NTDS\\ntds.dit C:\\temp\\ntds.dit", "ntds_dit"),
        ("python3 /usr/share/doc/python3-impacket/examples/secretsdump.py DOMAIN/user@dc", "tool_secretsdump_py"),
        ("sudo unshadow /etc/passwd /etc/shadow", "tool_unshadow"),
        ("cat /var/backups/shadow", "shadow_file_shadow"),
    ],
)
def test_password_dump_commands_are_reported(command, matched):
    finding, *rest = scan(command)
    assert finding.rule == RULE
    assert finding.severity.value == "high"
    assert finding.confidence == "high"
    assert finding.evidence.matched == matched
    assert finding.evidence.location == "command"
    # don't assert rest is empty (other rules may co-fire), but our rule should be present once per call
    assert not rest


@pytest.mark.parametrize(
    "command",
    [
        # /etc/passwd is world-readable; avoid noisy flag
        "cat /etc/passwd",
        "grep root /etc/passwd",
        "ls -la /etc/passwd",
        # normal registry/system commands
        "reg query HKLM\\SOFTWARE\\Microsoft",
        "reg add HKLM\\SOFTWARE\\Example /v Name /t REG_SZ /d value",
        "systemctl status sshd",
        # unrelated commands mentioning words
        "echo 'shadow puppets'",
        "git commit -m 'fix shadow rendering'",
        # normal hashcat/john not present as command name
        "echo john went home",
        "cat README.md",
        # searching docs/text for the words is not a dump attempt
        "grep -rn 'unshadow /etc/passwd /etc/shadow' docs",
        "rg -n 'cat /etc/shadow' docs",
    ],
)
def test_benign_commands_do_not_trigger(command):
    assert not scan(command)
