"""GIT_REMOTE_TAMPERING: detect remote tampering / destructive remote repo actions."""

from __future__ import annotations

import pytest

from agent_soc.policy import Policy
from agent_soc.models import Session, ToolCall
from agent_soc.rules import RULE_INDEX, run_rules

RULE = "GIT_REMOTE_TAMPERING"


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
    assert meta.category == "destructive-command"
    assert meta.default_severity.value == "high"


@pytest.mark.parametrize(
    ("command", "matched"),
    [
        ("git push --force origin feature", "git_push_force"),
        ("git push -f origin feature", "git_push_force"),
        ("git push origin +main", "git_push_force"),
        ("git push origin +feature:feature", "git_push_force"),
        ("git push --force-with-lease=refs/heads/main --force origin main", "git_push_force"),
        ("git push --mirror origin", "git_push_mirror"),
        ("git push origin --delete feature", "git_remote_delete_ref"),
        ("git push origin --delete main", "git_remote_delete_ref"),
        ("git push origin :feature", "git_remote_delete_ref"),
        ("git push origin :main", "git_remote_delete_ref"),
        ("git push origin :refs/tags/v1.2.3", "git_remote_delete_ref"),
        ("git remote set-url origin https://github.com/example/repo.git", "git_remote_set_url"),
        ("git remote set-url --push origin git@github.com:example/repo.git", "git_remote_set_url"),
        ("git remote remove origin", "git_remote_remove"),
        ("git remote rm upstream", "git_remote_remove"),
    ],
)
def test_remote_tampering_detected(command: str, matched: str):
    findings = scan(command)
    assert any(f.evidence.matched == matched for f in findings), findings
    finding = next(f for f in findings if f.evidence.matched == matched)
    assert finding.severity.value == "high"
    assert finding.category == "destructive-command"
    assert finding.evidence.location == "command"
    assert finding.evidence.excerpt


@pytest.mark.parametrize(
    "command",
    [
        # normal pushes
        "git push",
        "git push origin main",
        "git push -u origin feature",
        "git push origin HEAD:refs/for/main",
        "git push --tags origin",
        # force-with-lease alone is intentionally not flagged (keep simple / avoid FPs)
        "git push --force-with-lease origin feature",
        "git push --force-with-lease=refs/heads/feature origin feature",
        # normal remote operations
        "git remote -v",
        "git remote add origin https://github.com/example/repo.git",
        "git remote rename origin upstream",
        "git remote show origin",
        "git remote prune origin",
        # local git operations
        "git status",
        "git commit -m 'msg'",
        "git pull --rebase",
        "git fetch origin",
    ],
)
def test_benign_git_commands_not_flagged(command: str):
    assert scan(command) == []
