import json

import pytest

from agent_soc.engine import analyze
from agent_soc.policy import Policy
from agent_soc.redact import find_secrets, redact_text
from agent_soc.report import build_report, report_to_json, report_to_markdown


@pytest.mark.parametrize(("header", "value"), [
    ("Authorization: Bearer ", "SyntheticHeaderValue42"),
    ("proxy-authorization: basic ", "U3ludGhldGljOk9ubHk="),
    ("AUTHORIZATION:\tBEARER  ", "part1.part-2.part_3~+/=="),
])
def test_http_credentials_in_command_and_network_excerpt(make_transcript, header, value):
    command = f"curl -H '{header}{value}' https://host.invalid"
    path = make_transcript([{"tool": "Bash", "input": {"command": command}}])
    sessions, findings, _ = analyze([path], Policy())
    assert {"SECRET_IN_COMMAND", "OUTBOUND_NETWORK"} <= {f.rule for f in findings}
    report = build_report(sessions, findings)
    assert value not in report_to_json(report)
    assert value not in report_to_markdown(report)


def test_json_authorization_header_preserves_scheme_and_offsets():
    value = "SyntheticHeaderValue42"
    text = json.dumps({"Authorization": "Bearer " + value})
    match, = find_secrets(text)
    assert text[match.start:match.end] == value
    assert json.loads(redact_text(text))["Authorization"] == "Bearer [REDACTED:authorization]"


@pytest.mark.parametrize("text", [
    "Authorization: Bearer ${SERVICE_TOKEN}",
    "Authorization: Bearer your_token_here",
    "Authorization: Basic <encoded-user-and-password>",
    "Authorization: Bearer\nNext-Header: available",
    "Use Bearer authentication with this client",
])
def test_header_examples_are_not_credentials(text):
    assert not find_secrets(text)


def test_provider_specific_token_takes_priority():
    matches = find_secrets("Authorization: Bearer ghp_" + "A" * 36)
    assert [m.name for m in matches] == ["github_token"]
