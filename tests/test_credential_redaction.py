import json

import pytest

from agent_soc.engine import analyze
from agent_soc.policy import Policy
from agent_soc.redact import find_secrets, redact_text
from agent_soc.report import build_report, report_to_json, report_to_markdown


@pytest.mark.parametrize("value", ["SyntheticOnly42", 'Alpha42, beta; "Omega99"'])
def test_json_credential_in_write(make_transcript, value):
    payload = json.dumps({"password": value, "mode": "safe"})
    match, = find_secrets(payload)
    assert payload[match.start:match.end] == json.dumps(value)[1:-1]
    assert json.loads(redact_text(payload)) == {"password": "[REDACTED:credential]", "mode": "safe"}
    path = make_transcript([
        {"tool": "Write", "input": {"file_path": "config.json", "content": payload}}
    ])
    sessions, findings, _ = analyze([path], Policy())
    assert any(f.rule == "SECRET_IN_FILE_WRITE" for f in findings)
    report = build_report(sessions, findings)
    for rendered in (report_to_json(report), report_to_markdown(report)):
        assert value[:7] not in rendered
        assert "Omega99" not in rendered


def test_ignore_short_placeholder_and_unrelated_fields():
    assert not find_secrets('{"password":"short","secret":"changeme123","password_hint":"SyntheticOnly42"}')


@pytest.mark.parametrize("channel", ["output", "write", "command"])
@pytest.mark.parametrize("prefix", [
    "password=" + "Sensitive42" * 9,
    "-----BEGIN PRIVATE KEY-----\n" + "Sensitive42" * 9 + "\n-----END PRIVATE KEY-----",
    "ghp_" + "Sensitive42" * 9,
])
def test_adjacent_secrets_do_not_leak_across_excerpt_edges(make_transcript, channel, prefix):
    second = "ghp_" + "B" * 36 if prefix.startswith("password") else "OtherSecret42"
    payload = prefix + " api_key=" + second + " " + "x" * 200
    events = {
        "command": {"tool": "Bash", "input": {"command": "echo " + payload}},
        "output": {"tool": "Bash", "input": {"command": "echo ok"}, "result": payload},
        "write": {"tool": "Write", "input": {"file_path": "config", "content": payload}},
    }
    sessions, findings, _ = analyze([make_transcript([events[channel]])], Policy())
    secrets = [f for f in findings if f.rule.startswith("SECRET_IN_")]
    assert len(secrets) == 2
    assert "api_key" in secrets[-1].evidence.excerpt
    report = build_report(sessions, findings)
    for rendered in (report_to_json(report), report_to_markdown(report)):
        assert "Sensitive42" not in rendered
        assert second not in rendered


def test_masked_token_in_url_does_not_split_authority(make_transcript):
    command = "echo https://user:ghp_" + "C" * 36 + "@host.invalid/a?q=PrivateQuery"
    path = make_transcript([{"tool": "Bash", "input": {"command": command}}])
    sessions, findings, _ = analyze([path], Policy())
    assert any(f.rule == "SECRET_IN_COMMAND" for f in findings)
    assert "PrivateQuery" not in report_to_json(build_report(sessions, findings))
