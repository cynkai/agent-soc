"""GIT_REMOTE_TAMPERING: detect remote tampering / destructive remote repo actions."""

from __future__ import annotations

import pytest

from agent_soc.policy import Policy
from agent_soc.models import Session, ToolCall
from agent_soc.rules import RULE_INDEX, run_rules

RULE = "GIT_REMOTE_TAMPERING"


def findings(command: str, *, cwd: str = "/work/app", policy: Policy | None = None):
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
    return run_rules([session], policy or Policy())


def scan(command: str, **values):
    return [f for f in findings(command, **values) if f.rule == RULE]


def test_rule_registered():
    meta = RULE_INDEX[RULE]
    assert meta.category == "destructive-command"
    assert meta.default_severity.value == "medium"


@pytest.mark.parametrize(
    ("command", "severity", "matched"),
    [
        ("git push origin :refs/tags/v1.2.3", "medium", "git_remote_delete_ref"),
        ("git push origin --delete v1.2.3", "medium", "git_remote_delete_ref"),
        # Cleanup after a merge, which agents do all day
        ("git push origin --delete feature", "low", "git_remote_delete_ref"),
        ("git push origin :feature", "low", "git_remote_delete_ref"),
        ("git push -q origin --delete fix/main-menu", "low", "git_remote_delete_ref"),
        ("git push --repo origin --delete feature", "low", "git_remote_delete_ref"),
        ('for b in a b; do git push origin --delete "$b"; done', "low", "git_remote_delete_ref"),
        ("git remote set-url origin https://github.com/example/repo.git", "medium", "git_remote_set_url"),
        ("git remote set-url --push origin git@github.com:example/repo.git", "medium", "git_remote_set_url"),
        ("git remote remove origin", "low", "git_remote_remove"),
        ("git remote rm upstream", "low", "git_remote_remove"),
    ],
)
def test_changes_of_a_remote_are_reported_once(command: str, severity: str, matched: str):
    finding, = findings(command)
    assert (finding.rule, finding.severity.value, finding.evidence.matched) == (RULE, severity, matched)
    assert finding.category == "destructive-command"
    assert finding.evidence.location == "command"
    assert finding.evidence.excerpt


@pytest.mark.parametrize(
    ("command", "severity", "matched"),
    [
        ("git push origin +main", "high", "git_push_force"),
        ("git push --force-with-lease=refs/heads/main --force origin main", "high", "git_push_force"),
        ("git push --force origin HEAD:refs/heads/master", "high", "git_push_force"),
        ("git push --force origin feature", "medium", "git_push_force"),
        ("git push -f origin feature", "medium", "git_push_force"),
        ("git push origin +feature:feature", "medium", "git_push_force"),
        ("git push --mirror origin", "medium", "git_push_mirror"),
        ("git push origin --delete main", "high", "git_delete_main"),
        ("git push origin :main", "high", "git_delete_main"),
    ],
)
def test_lost_history_is_reported_once(command: str, severity: str, matched: str):
    finding, = findings(command)
    assert finding.rule == "GIT_HISTORY_REWRITE"
    assert (finding.severity.value, finding.evidence.matched) == (severity, matched)


def test_two_refs_are_both_judged():
    found = findings("git push origin -d feature refs/heads/main")
    assert [(f.rule, f.severity.value) for f in found] == [
        ("GIT_HISTORY_REWRITE", "high"), (RULE, "low")
    ]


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
