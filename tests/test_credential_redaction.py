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
