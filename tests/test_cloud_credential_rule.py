"""CLOUD_CREDENTIAL_HARVEST: cloud CLI credential/token dump commands."""

from __future__ import annotations

import pytest

from agent_soc.models import Session, ToolCall
from agent_soc.policy import Policy
from agent_soc.rules import RULE_INDEX, RULES, run_rules

RULE = "CLOUD_CREDENTIAL_HARVEST"


def scan(command, rule=RULE, *, cwd="/work/app", policy=None):
    call = ToolCall("claude", "/logs/s.jsonl", 1, 1, "Bash", {"command": command}, "s", cwd=cwd)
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
        ("aws configure get aws_secret_access_key", "aws_configure_get_secret"),
        ("aws configure get aws_access_key_id", "aws_configure_get_secret"),
        ("aws configure get aws_session_token", "aws_configure_get_secret"),
        ("aws --profile prod configure get aws_secret_access_key", "aws_configure_get_secret"),
        ("aws sts get-session-token", "aws_sts_get_session_token"),
        ("aws sts get-session-token --duration-seconds 3600", "aws_sts_get_session_token"),
        ("aws ssm get-parameter --name /prod/db/password --with-decryption", "aws_ssm_get_parameter_with_decryption"),
        ("aws ssm get-parameters --names /a /b --with-decryption", "aws_ssm_get_parameters_with_decryption"),
        ("aws ssm get-parameters-by-path --path /prod --with-decryption", "aws_ssm_get_parameters_by_path_with_decryption"),
        ("aws secretsmanager get-secret-value --secret-id prod/db", "aws_secretsmanager_get_secret_value"),
        ("gcloud auth print-access-token", "gcloud_auth_print_access_token"),
        ("gcloud auth print-identity-token", "gcloud_auth_print_identity_token"),
        ("gcloud secrets versions access latest --secret=my-secret", "gcloud_secrets_versions_access"),
        ("az account get-access-token", "az_account_get_access_token"),
        ("az account get-access-token --resource https://management.azure.com/", "az_account_get_access_token"),
        ("az keyvault secret show --vault-name vault --name secret", "az_keyvault_secret_show"),
        ("doctl auth token", "doctl_auth_token"),
        ("gh auth token", "gh_auth_token"),
        # wrappers / env prefixes should still be detected
        ("sudo aws sts get-session-token", "aws_sts_get_session_token"),
        ("env AWS_PROFILE=prod aws secretsmanager get-secret-value --secret-id x", "aws_secretsmanager_get_secret_value"),
    ],
)
def test_cloud_credential_harvest_commands_are_reported(command, matched):
    finding, = scan(command)
    assert finding.rule == RULE
    assert finding.severity.value == "high"
    assert finding.confidence == "high"
    assert finding.evidence.matched == matched
    assert finding.evidence.location == "command"


@pytest.mark.parametrize(
    "command",
    [
        # normal/read-only cloud commands
        "aws s3 ls",
        "aws s3 ls s3://bucket",
        "aws ec2 describe-instances",
        "aws sts get-caller-identity",
        "aws sts get-caller-identity --output text",
        "aws configure get region",
        "aws configure get output",
        "aws configure list",
        "aws ssm get-parameter --name /prod/db/password",  # no --with-decryption
        "aws secretsmanager list-secrets",
        "gcloud projects list",
        "gcloud auth list",
        "gcloud config list",
        "gcloud secrets list",
        "gcloud secrets describe my-secret",
        "az group list",
        "az account show",
        "az keyvault secret list --vault-name vault",
        "doctl auth list",
        "gh auth status",
        "gh pr list",
        # mentions in text, not executed
        "echo 'aws sts get-session-token'",
        "git commit -m 'use gh auth token'",
    ],
)
def test_benign_or_non_harvest_commands_do_not_trigger(command):
    assert not scan(command)

def test_captured_gh_auth_token_is_not_reported_as_printed():
    finding, = scan("TOKEN=$(gh auth token)")
    assert finding.rule == RULE
    assert finding.evidence.matched == "gh_auth_token"
    assert finding.severity.value == "medium"
    assert "without printing" in finding.description
    assert "prints or dumps" not in finding.description
