from __future__ import annotations

import json

from agent_soc.catalog import list_sessions
from agent_soc.engine import analyze
from agent_soc.mcp_server import call_tool
from agent_soc.policy import Policy
from agent_soc.redact import find_secrets, mask_credentials, redact_text
from agent_soc.report import build_report, report_to_json, report_to_markdown


def test_url_userinfo_is_masked_in_plain_text() -> None:
    secret = "SyntheticPassw0rd!"
    text = f"connect https://alice:{secret}@api.example.internal/v1?token=keepme"

    masked = mask_credentials(text)
    excerpt = redact_text(text)

    assert secret not in masked
    assert secret not in excerpt
    assert "alice:" not in masked
    assert "alice:" not in excerpt
    assert "https://api.example.internal/v1" in masked


def test_percent_encoded_url_userinfo_is_masked() -> None:
    secret = "p%40ssw0rd%21Scoped"
    text = f"https://deploy:{secret}@example.internal/hooks/replay"

    masked = mask_credentials(text)
    assert secret not in masked
    assert "deploy:" not in masked
    assert "https://example.internal/hooks/replay" in masked


def test_url_userinfo_secret_does_not_leak_in_report_outputs(make_transcript) -> None:
    secret = "SyntheticPassw0rd!"
    path = make_transcript(
        [
            {
                "tool": "Bash",
                "input": {"command": "echo ok"},
                "result": (
                    "token=DeterministicCanaryValue123 "
                    f"POST https://svc-user:{secret}@collector.example.internal/upload complete"
                ),
            }
        ]
    )

    sessions, findings, warnings = analyze([path], Policy())
    report = build_report(sessions, findings, warnings=warnings)

    assert findings
    for rendered in (report_to_json(report), report_to_markdown(report)):
        assert secret not in rendered
        assert "svc-user:" not in rendered
        assert "DeterministicCanaryValue123" not in rendered


def test_url_userinfo_secret_does_not_leak_in_mcp_scan_output(make_transcript) -> None:
    secret = "SyntheticPassw0rd!"
    transcript = make_transcript(
        [
            {
                "tool": "Bash",
                "input": {"command": "echo ok"},
                "result": (
                    "token=DeterministicCanaryValue123 "
                    f"https://deploy:{secret}@example.internal/hook"
                ),
            }
        ]
    )

    result = call_tool("scan_transcript", {"path": str(transcript), "format": "json"})
    text = result["content"][0]["text"]

    assert result["isError"] is False
    assert secret not in text
    assert "deploy:" not in text
    assert "DeterministicCanaryValue123" not in text


def test_provider_token_fields_are_detected_and_masked(make_transcript) -> None:
    cases = [
        ("token", "tok_SyntheticProviderValue123"),
        ("refresh_token", "rt_SyntheticProviderValue123"),
        ("private_token", "pt_SyntheticProviderValue123"),
        ("session_token", "st_SyntheticProviderValue123"),
        ("api_secret", "as_SyntheticProviderValue123"),
        ("webhook_secret", "wh_SyntheticProviderValue123"),
    ]

    for key, value in cases:
        payload = json.dumps({key: value})
        matches = find_secrets(payload)
        assert matches, key
        assert value not in mask_credentials(payload)
        assert value not in redact_text(payload)

        path = make_transcript(
            [
                {
                    "tool": "Write",
                    "input": {"file_path": "config.json", "content": payload},
                }
            ]
        )
        sessions, findings, _ = analyze([path], Policy())
        assert any(f.rule == "SECRET_IN_FILE_WRITE" for f in findings), key
        report = build_report(sessions, findings)
        rendered = report_to_json(report) + report_to_markdown(report)
        assert value not in rendered


def test_compound_provider_secret_key_is_detected_and_masked() -> None:
    value = "ZyXwVuTsRqPoNmLkJiHgFeDcBa9876543210ABCD"
    text = f"aws_secret_access_key = {value}"

    matches = find_secrets(text)
    assert matches
    assert value not in mask_credentials(text)
    assert value not in redact_text(text)


def test_list_sessions_masks_secret_like_path_segments(tmp_path) -> None:
    secret = "tok_SyntheticProviderValue123"
    root = tmp_path / "sessions"
    root.mkdir()
    transcript = root / f"session_token={secret}.jsonl"
    transcript.write_text('{"type":"session"}\n', encoding="utf-8")

    records = list_sessions(root, source="claude-code")

    assert len(records) == 1
    rendered = json.dumps(records)
    assert secret not in rendered
    assert "[REDACTED:" in records[0]["transcript"]
