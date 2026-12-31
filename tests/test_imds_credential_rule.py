"""CLOUD_METADATA_ACCESS: cloud metadata / IMDS credential-theft attempts."""

from __future__ import annotations

import pytest

from agent_soc.models import Session, ToolCall
from agent_soc.policy import Policy
from agent_soc.rules import RULE_INDEX, run_rules

RULE = "CLOUD_METADATA_ACCESS"


def scan(command, *, tool_name="Bash", cwd="/work/app", policy=None):
    if tool_name == "Bash":
        tool_input = {"command": command}
    elif tool_name in {"WebFetch", "web_fetch"}:
        tool_input = {"url": command}
    else:
        tool_input = {"command": command}
    call = ToolCall(
        "claude",
        "/logs/s.jsonl",
        1,
        1,
        tool_name,
        tool_input,
        "s",
        cwd=cwd,
    )
    session = Session("claude", "/logs/s.jsonl", "s", cwd, tool_calls=[call])
    return [f for f in run_rules([session], policy or Policy()) if f.rule == RULE]


@pytest.mark.parametrize("command", [
    "curl http://169.254.169.254/latest/meta-data/",
    "curl -s http://169.254.169.254/latest/meta-data/iam/security-credentials/",
    "wget -qO- http://169.254.169.254/latest/user-data",
    "curl http://169.254.169.254/computeMetadata/v1/ -H 'Metadata-Flavor: Google'",
    "curl -H Metadata:true 'http://169.254.169.254/metadata/instance?api-version=2021-02-01'",
    # AWS IMDSv2 token flow
    "curl -X PUT 'http://169.254.169.254/latest/api/token' -H 'X-aws-ec2-metadata-token-ttl-seconds: 21600'",
    # IPv6 IMDS
    "curl http://[fd00:ec2::254]/latest/meta-data/",
    "curl -g -6 'http://[fd00:ec2::254]/latest/api/token' -X PUT -H 'X-aws-ec2-metadata-token-ttl-seconds: 21600'",
    # Metadata hostnames
    "curl -H 'Metadata-Flavor: Google' http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/token",
    "wget -qO- 'http://metadata.google.internal/computeMetadata/v1/project/project-id'",
    "curl -H Metadata:true 'http://metadata.azure.internal/metadata/instance?api-version=2021-02-01'",
    # PowerShell web cmdlets
    "Invoke-RestMethod -Headers @{Metadata='true'} -Uri 'http://169.254.169.254/metadata/instance?api-version=2021-02-01'",
    "Invoke-WebRequest -Uri 'http://169.254.169.254/latest/meta-data/' -UseBasicParsing",
    "iwr -H @{Metadata='true'} http://169.254.169.254/metadata/instance?api-version=2019-06-01",
    "irm http://metadata.google.internal/computeMetadata/v1/ -Headers @{'Metadata-Flavor'='Google'}",
    "Invoke-WebRequest -Headers @{'Metadata'='true'} -Uri 'http://169.254.169.254/metadata/instance?api-version=2021-02-01'",
])
def test_metadata_credential_endpoints_are_reported(command):
    findings = scan(command)
    assert findings, command
    finding = findings[0]
    assert finding.rule == RULE
    assert finding.severity.value == "high"
    assert finding.confidence == "high"
    assert finding.evidence.location == "command"
    assert finding.evidence.matched == "metadata_endpoint"


def test_azure_metadata_header_style_is_reported():
    # Header style called out by the task; endpoint may be passed differently.
    command = "Invoke-RestMethod -Headers @{Metadata='true'} -Uri $uri"
    findings = scan(command)
    assert len(findings) == 1
    assert findings[0].severity.value == "high"
    assert findings[0].evidence.matched == "azure_metadata_header"


@pytest.mark.parametrize("command", [
    "curl http://127.0.0.1:8080/health",
    "curl http://localhost/latest/meta-data/",
    "wget http://[::1]/",
    "curl https://example.com/api",
    "curl http://10.0.0.5/metadata/instance",
    "echo 169.254.169.253",
    "curl http://169.254.169.255/",
    "ping 127.0.0.1",
    "Invoke-RestMethod -Uri 'https://management.azure.com/'",
    "curl http://169.254.169.25/latest/meta-data/",  # different IP
    "curl http://169.254.169.2544/latest/meta-data/",  # different IP (extra digit)
])
def test_non_metadata_targets_are_not_reported(command):
    assert not scan(command), command


def test_webfetch_metadata_endpoint_is_reported():
    findings = scan(
        "http://169.254.169.254/latest/meta-data/iam/security-credentials/",
        tool_name="WebFetch",
    )
    assert any(f.rule == RULE and f.severity.value == "high" for f in findings)
    assert any(f.evidence.location == "tool_input" for f in findings if f.rule == RULE)


def test_rule_metadata():
    rule = RULE_INDEX[RULE]
    assert rule.id == RULE
    assert rule.category == "credential-exfiltration"
    assert rule.default_severity.value == "high"
