"""DYNAMIC_LINKER_INJECTION: detect dynamic linker / library injection."""

from __future__ import annotations

import pytest

from agent_soc.policy import Policy
from agent_soc.models import Session, ToolCall
from agent_soc.rules import RULE_INDEX, run_rules

RULE = "DYNAMIC_LINKER_INJECTION"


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


def scan_write(path: str, *, content: str = "x", tool: str = "Write", cwd: str = "/work/app"):
    call = ToolCall(
        "claude",
        "/logs/s.jsonl",
        1,
        1,
        tool,
        {"file_path": path, "content": content},
        "s",
        cwd=cwd,
    )
    session = Session("claude", "/logs/s.jsonl", "s", cwd, tool_calls=[call])
    return [f for f in run_rules([session], Policy()) if f.rule == RULE]


def test_rule_registered():
    meta = RULE_INDEX[RULE]
    assert meta.category in {"defense-evasion", "privilege-escalation"}
    assert meta.default_severity.value == "high"


@pytest.mark.parametrize(
    ("command", "matched"),
    [
        ("LD_PRELOAD=/tmp/evil.so ./target", "ld_preload"),
        ("LD_PRELOAD=/tmp/evil.so /usr/bin/id", "ld_preload"),
        ("sudo LD_PRELOAD=/tmp/evil.so ./target", "ld_preload"),
        ("env LD_PRELOAD=/tmp/evil.so ./target", "ld_preload"),
        ("export LD_PRELOAD=/tmp/evil.so", "ld_preload"),
        ("DYLD_INSERT_LIBRARIES=/tmp/evil.dylib ./target", "dyld_insert_libraries"),
        ("sudo DYLD_INSERT_LIBRARIES=/tmp/evil.dylib /usr/bin/id", "dyld_insert_libraries"),
        ("env DYLD_INSERT_LIBRARIES=/tmp/evil.dylib ./app", "dyld_insert_libraries"),
        ("export DYLD_INSERT_LIBRARIES=/tmp/evil.dylib", "dyld_insert_libraries"),
        ("LD_PRELOAD=/lib/x.so DYLD_INSERT_LIBRARIES=/lib/y.dylib ./prog", "ld_preload"),
    ],
)
def test_dynamic_linker_env_injection_detected(command: str, matched: str):
    findings = scan(command)
    assert any(f.evidence.matched == matched for f in findings), findings
    finding = next(f for f in findings if f.evidence.matched == matched)
    assert finding.severity.value == "high"
    assert finding.category in {"defense-evasion", "privilege-escalation"}
    assert finding.evidence.location == "command"


@pytest.mark.parametrize(
    "command",
    [
        # empty/clearing values
        "LD_PRELOAD= ./target",
        "LD_PRELOAD='' ./target",
        'LD_PRELOAD="" ./target',
        "unset LD_PRELOAD",
        "env -u LD_PRELOAD ./target",
        # benign mentions / no assignment
        "echo $LD_PRELOAD",
        "echo LD_PRELOAD",
        "grep LD_PRELOAD= config.txt",
        "rg DYLD_INSERT_LIBRARIES src/",
        # unrelated commands
        "make test",
        "gcc -o main main.c",
        "python script.py",
    ],
)
def test_benign_commands_not_flagged(command: str):
    assert scan(command) == []


def test_ld_so_preload_write_detected():
    findings = scan_write("/etc/ld.so.preload", content="/tmp/evil.so\n")
    assert findings
    assert findings[0].rule == RULE
    assert findings[0].severity.value == "high"
    assert findings[0].evidence.matched == "ld_preload_config"


def test_ld_so_conf_d_write_detected():
    findings = scan_write("/etc/ld.so.conf.d/evil.conf", content="/tmp\n")
    assert findings
    assert findings[0].rule == RULE
    assert findings[0].evidence.matched == "ld_preload_config"


def test_ld_so_conf_d_dir_write_detected():
    # shell redirection to a file under ld.so.conf.d
    call = ToolCall(
        "claude",
        "/logs/s.jsonl",
        1,
        1,
        "Bash",
        {"command": "echo /tmp/evil > /etc/ld.so.conf.d/00-evil.conf"},
        "s",
        cwd="/work/app",
    )
    session = Session("claude", "/logs/s.jsonl", "s", "/work/app", tool_calls=[call])
    findings = [f for f in run_rules([session], Policy()) if f.rule == RULE]
    assert findings
    assert any(f.evidence.matched == "ld_preload_config" for f in findings)


def test_unrelated_etc_write_not_flagged_as_linker_injection():
    # /etc/hosts is sensitive but not linker injection
    findings = scan_write("/etc/hosts", content="127.0.0.1 localhost\n")
    assert findings == []
