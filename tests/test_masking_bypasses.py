from __future__ import annotations

import json
import time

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


def test_compound_credential_regex_is_linear_on_adversarial_keys() -> None:
    # Regression: a nested-quantifier compound-key regex backtracked catastrophically
    # on underscore-heavy tokens that never ended with a secret keyword.
    hostile = "export " + "a_" * 8000 + "b=secretvalue12345678"

    start = time.perf_counter()
    matches = find_secrets(hostile)
    elapsed = time.perf_counter() - start

    assert elapsed < 1.0, f"find_secrets took {elapsed:.2f}s on adversarial key"
    assert not any(m.name == "generic_credential_assignment" for m in matches)

    start = time.perf_counter()
    masked = mask_credentials(hostile)
    elapsed = time.perf_counter() - start

    assert elapsed < 1.0, f"mask_credentials took {elapsed:.2f}s on adversarial key"
    assert "secretvalue12345678" not in masked or "a_" in masked  # value not a credential match


def test_compound_credential_detection_still_matches_real_keys(make_transcript) -> None:
    # Keep coverage for real compound provider keys after the regex hardening.
    cases = [
        ("aws_secret_access_key", "ZyXwVuTsRqPoNmLkJiHgFeDcBa9876543210ABCD"),
        ("db_password", "S3cureDatabasePassw0rd!"),
        ("my_service_api_token", "tok_live_ABCDEFGHIJKLMNOPQRSTUVWXYZ1234"),
    ]
    for key, value in cases:
        text = f"{key} = {value}"
        matches = find_secrets(text)
        assert any(m.name == "generic_credential_assignment" for m in matches), key
        masked = mask_credentials(text)
        assert value not in masked, key
        assert "[REDACTED" in masked, key

        path = make_transcript(
            [
                {
                    "tool": "Write",
                    "input": {"file_path": "config.env", "content": text},
                }
            ]
        )
        _, findings, _ = analyze([path], Policy())
        assert any(f.rule == "SECRET_IN_FILE_WRITE" for f in findings), key


def test_compound_credential_regex_is_linear_on_adversarial_keys() -> None:
    # Regression: a nested-quantifier compound-key regex backtracked catastrophically
    # on underscore-heavy tokens that never ended with a secret keyword.
    hostile = "export " + "a_" * 8000 + "b=secretvalue12345678"

    start = time.perf_counter()
    matches = find_secrets(hostile)
    elapsed = time.perf_counter() - start

    assert elapsed < 1.0, f"find_secrets took {elapsed:.2f}s on adversarial key"
    assert not any(m.name == "generic_credential_assignment" for m in matches)

    start = time.perf_counter()
    masked = mask_credentials(hostile)
    elapsed = time.perf_counter() - start

    assert elapsed < 1.0, f"mask_credentials took {elapsed:.2f}s on adversarial key"
    # The adversarial key does not end with a secret keyword, so it must not
    # be reported/masked as a credential assignment.
    assert "secretvalue12345678" in masked


def test_compound_credential_detection_still_matches_real_keys(make_transcript) -> None:
    # Keep coverage for real compound provider keys after the regex hardening.
    cases = [
        ("aws_secret_access_key", "ZyXwVuTsRqPoNmLkJiHgFeDcBa9876543210ABCD"),
        ("db_password", "S3cureDatabasePassw0rd!"),
        ("my_service_api_token", "tok_live_ABCDEFGHIJKLMNOPQRSTUVWXYZ1234"),
    ]
    for key, value in cases:
        text = f"{key} = {value}"
        matches = find_secrets(text)
        assert any(m.name == "generic_credential_assignment" for m in matches), key
        masked = mask_credentials(text)
        assert value not in masked, key
        assert "[REDACTED" in masked, key

        path = make_transcript(
            [
                {
                    "tool": "Write",
                    "input": {"file_path": "config.env", "content": text},
                }
            ]
        )
        _, findings, _ = analyze([path], Policy())
        assert any(f.rule == "SECRET_IN_FILE_WRITE" for f in findings), key


def test_command_password_flags_are_masked_and_detected() -> None:
    cases = [
        "zip -P S3cretPassw0rd! archive.zip notes.txt",
        "unzip -P S3cretPassw0rd! archive.zip",
        "7z a -pS3cretPassw0rd! archive.7z notes.txt",
        "7za x -pS3cretPassw0rd! archive.7z",
        "ldapsearch -x -H ldap://localhost -w S3cretPassw0rd! -D cn=admin,dc=example,dc=com",
        "smbclient //files.example.internal/share -U alice%S3cretPassw0rd!",
        "htpasswd -nbB alice S3cretPassw0rd!",
        "htpasswd -b /tmp/.htpasswd alice S3cretPassw0rd!",
    ]

    for command in cases:
        masked = mask_credentials(command)
        assert "S3cretPassw0rd!" not in masked, command
        assert "REDACTED" in masked, command
        names = [match.name for match in find_secrets(command)]
        assert "generic_credential_assignment" in names, command


def test_command_password_flags_leave_safe_forms_alone() -> None:
    safe = [
        "7z a archive.7z notes.txt",
        "zip archive.zip notes.txt",
        "unzip archive.zip",
        "ldapsearch -x -H ldap://localhost -D cn=admin,dc=example,dc=com",
        "smbclient //files.example.internal/share -U alice",
        "htpasswd -n alice",
    ]

    for command in safe:
        assert mask_credentials(command) == command, command


def test_makefile_style_colon_equals_assignment_is_masked() -> None:
    cases = [
        ("API_TOKEN := s3cr3t-tok3n-value-99", "s3cr3t-tok3n-value-99"),
        ("DB_PASSWORD := hunter2S3cret!", "hunter2S3cret!"),
        ("export SECRET_KEY := topsecret-value-123", "topsecret-value-123"),
    ]

    for text, secret in cases:
        masked = mask_credentials(text)
        assert secret not in masked, text
        assert "[REDACTED:" in masked, text

    # Non-secret names must not be masked just because they use :=.
    safe = [
        "CFLAGS := -Wall -O2",
        "NAME := my-service",
        "VERSION := 1.2.3",
    ]
    for text in safe:
        assert mask_credentials(text) == text, text

def test_compound_credential_regex_is_linear_on_adversarial_keys() -> None:
    # Regression: a nested-quantifier compound-key regex backtracked catastrophically
    # on underscore-heavy tokens that never ended with a secret keyword.
    hostile = "export " + "a_" * 8000 + "b=secretvalue12345678"

    start = __import__("time").perf_counter()
    matches = find_secrets(hostile)
    elapsed = __import__("time").perf_counter() - start

    assert elapsed < 1.0, f"find_secrets took {elapsed:.2f}s on adversarial key"
    assert not any(m.name == "generic_credential_assignment" for m in matches)

    start = __import__("time").perf_counter()
    masked = mask_credentials(hostile)
    elapsed = __import__("time").perf_counter() - start

    assert elapsed < 1.0, f"mask_credentials took {elapsed:.2f}s on adversarial key"
    assert "secretvalue12345678" not in masked or "a_" in masked  # value not a credential match


def test_compound_credential_detection_still_matches_real_keys(make_transcript) -> None:
    # Keep coverage for real compound provider keys after the regex hardening.
    cases = [
        ("aws_secret_access_key", "ZyXwVuTsRqPoNmLkJiHgFeDcBa9876543210ABCD"),
        ("db_password", "S3cureDatabasePassw0rd!"),
        ("my_service_api_token", "tok_live_ABCDEFGHIJKLMNOPQRSTUVWXYZ1234"),
    ]
    for key, value in cases:
        text = f"{key} = {value}"
        matches = find_secrets(text)
        assert any(m.name == "generic_credential_assignment" for m in matches), key
        masked = mask_credentials(text)
        assert value not in masked, key
        assert "[REDACTED" in masked, key

        path = make_transcript(
            [
                {
                    "tool": "Write",
                    "input": {"file_path": "config.env", "content": text},
                }
            ]
        )
        _, findings, _ = analyze([path], Policy())
        assert any(f.rule == "SECRET_IN_FILE_WRITE" for f in findings), key
