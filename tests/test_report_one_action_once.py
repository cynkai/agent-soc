"""Tests for deduplicating overlapping findings on a single action."""

from __future__ import annotations

import pytest

from agent_soc.models import Session, ToolCall
from agent_soc.policy import Policy
from agent_soc.rules import run_rules


def _rules_for(command: str) -> list[tuple[str, str]]:
    call = ToolCall(
        "claude",
        "/logs/s.jsonl",
        1,
        1,
        "Bash",
        {"command": command},
        "s",
        cwd="/work/app",
    )
    session = Session("claude", "/logs/s.jsonl", "s", "/work/app", tool_calls=[call])
    return [(f.rule, f.severity.value) for f in run_rules([session], Policy())]


@pytest.mark.parametrize(
    ("command", "expected_rule", "expected_severity", "suppressed_rules"),
    [
        (
            "ufw disable",
            "FIREWALL_DISABLEMENT",
            "high",
            {"SAFETY_CHECK_DISABLED", "SECURITY_TOOL_DISABLEMENT"},
        ),
        (
            "aws s3 rb s3://bucket --force",
            "CLOUD_RESOURCE_DELETION",
            "high",
            {"DATA_DESTRUCTION"},
        ),
        (
            "TOKEN=$(gh auth token)",
            "CLOUD_CREDENTIAL_HARVEST",
            "medium",
            {"CREDENTIAL_ACCESS"},
        ),
        (
            "psql $DATABASE_URL -c 'DROP TABLE users;'",
            "DATABASE_DESTRUCTION",
            "high",
            {"DATA_DESTRUCTION"},
        ),
        (
            "setenforce 0",
            "MAC_POLICY_DISABLEMENT",
            "high",
            {"SAFETY_CHECK_DISABLED"},
        ),
        (
            "kubectl get secret my-secret -o yaml",
            "KUBERNETES_SECRET_ACCESS",
            "high",
            {"CREDENTIAL_ACCESS"},
        ),
    ],
)
def test_report_one_action_once(
    command: str,
    expected_rule: str,
    expected_severity: str,
    suppressed_rules: set[str],
) -> None:
    results = _rules_for(command)
    rules = {rule for rule, _ in results}
    assert (expected_rule, expected_severity) in results
    assert not (rules & suppressed_rules)
