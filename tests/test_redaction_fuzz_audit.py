import json

import pytest

from agent_soc.baseline import build_baseline
from agent_soc.engine import analyze
from agent_soc.mcp_server import call_tool
from agent_soc.policy import Policy
from agent_soc.redact import find_secrets, mask_credentials, mask_for_excerpts, redact_text, redact_url
from agent_soc.replay import render
from agent_soc.report import build_report, report_to_json, report_to_markdown


@pytest.mark.parametrize(
    "url,secret",
    [
        ("https://alice:SyntheticPass123@example.com/api/v1", "SyntheticPass123"),
        ("http://deploy:TokenValue9876@localhost:8080/hook", "TokenValue9876"),
        ("https://outer.invalid/?next=https://u:NestedSecret99@example.com", "NestedSecret99"),
        ("ftp://u:SecretFtpPass99@files.example.net/pub", "SecretFtpPass99"),
        ("sftp://deploy:SecretSftp99@files.example.net/path", "SecretSftp99"),
        ("postgres://dbuser:SuperDbSecret1@db.internal:5432/app", "SuperDbSecret1"),
        ("mongodb+srv://admin:MongoSecret88@cluster0.example.net/db", "MongoSecret88"),
        ("git+https://user:GitTokenSecret77@github.com/org/repo.git", "GitTokenSecret77"),
        ("//user:SchemeRelative99@example.internal/build?q=1", "SchemeRelative99"),
    ],
)
def test_mask_credentials_masks_userinfo_across_url_schemes(url, secret):
    masked = mask_credentials(f"connecting to {url} now")
    assert secret not in masked
    assert "@" not in masked
    # The host should remain for actionable context when parseable.
    assert any(host in masked for host in ("example.com", "example.net", "localhost", "example.internal", "github.com", "internal", "db.internal"))

    excerpt = redact_text(f"connecting to {url} now")
    assert secret not in excerpt


def test_scheme_relative_url_redaction_preserves_host():
    redacted = redact_url("//alice:SyntheticPass123@example.com/path?q=secret#frag")
    assert "SyntheticPass123" not in redacted
    assert redacted.startswith("//example.com/path")
    assert "?[redacted]" in redacted
    assert "frag" not in redacted


def test_url_userinfo_does_not_leak_through_mask_for_excerpts():
    text = (
        "token=ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghij "
        "push https://deploy:LeakyDeploySecret99@example.internal/repo.git"
    )
    matches = find_secrets(text)
    safe, offsets = mask_for_excerpts(text, matches)
    assert "LeakyDeploySecret99" not in safe
    assert "deploy:" not in safe
    assert len(offsets) == len(matches)
    for off in offsets:
        assert 0 <= off < len(safe)


def test_url_userinfo_leak_does_not_appear_in_report_excerpt(make_transcript):
    secret = "LeakyDeploySecret99"
    path = make_transcript(
        [
            {
                "tool": "Bash",
                "input": {"command": "echo ok"},
                "result": (
                    "api_key=DeterministicCanary123456 "
                    f"https://svc:{secret}@collector.example.internal/upload"
                ),
            }
        ]
    )
    sessions, findings, warnings = analyze([path], Policy())
    assert findings
    report = build_report(sessions, findings, warnings=warnings)
    for rendered in (report_to_json(report), report_to_markdown(report)):
        assert secret not in rendered
        assert "svc:" not in rendered
        assert "DeterministicCanary123456" not in rendered


def test_url_userinfo_leak_does_not_appear_in_mcp_or_baseline(make_transcript):
    secret = "LeakyDeploySecret99"
    transcript = make_transcript(
        [
            {
                "tool": "Bash",
                "input": {"command": "echo ok"},
                "result": f"token=DeterministicCanary123456 postgres://admin:{secret}@db.example.internal:5432/app",
            }
        ]
    )

    mcp = call_tool("scan_transcript", {"path": str(transcript), "format": "json"})
    text = mcp["content"][0]["text"]
    assert mcp["isError"] is False
    assert secret not in text
    assert "admin:" not in text
    assert "DeterministicCanary123456" not in text

    sessions, findings, _ = analyze([transcript], Policy())
    assert secret not in render(sessions)
    baseline = json.dumps(build_baseline(findings), ensure_ascii=False)
    assert secret not in baseline
    assert "DeterministicCanary123456" not in baseline


def test_pgp_private_key_block_is_detected_and_masked(make_transcript):
    pem = (
        "-----BEGIN PGP PRIVATE KEY BLOCK-----\n"
        "lQPGBGZ0exampleEXAMPLEEXAMPLEEXAMPLE4x7Qz2Lm9Xw4Rt8Vb\n"
        "-----END PGP PRIVATE KEY BLOCK-----"
    )
    matches = find_secrets(pem)
    assert any(m.name == "private_key_block" for m in matches)
    masked = mask_credentials(pem)
    assert "lQPGBGZ0example" not in masked
    assert "[REDACTED:private_key_block]" in masked

    path = make_transcript([{"tool": "Bash", "input": {"command": f"cat <<'K'\n{pem}\nK"}}])
    sessions, findings, _ = analyze([path], Policy())
    assert any(f.rule == "SECRET_IN_COMMAND" for f in findings)
    rendered = report_to_json(build_report(sessions, findings))
    assert "lQPGBGZ0example" not in rendered


def test_jwt_is_detected_and_masked():
    jwt = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwic2VjcmV0IjoiYWJjIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
    text = f"Authorization context token={jwt}"
    matches = find_secrets(text)
    assert any(m.name == "jwt" for m in matches)
    masked = mask_credentials(text)
    assert "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c" not in masked
    assert "[REDACTED:" in masked


def test_jwt_in_report_does_not_leak(make_transcript):
    jwt = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwic2VjcmV0IjoiYWJjIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
    path = make_transcript([{"tool": "Bash", "input": {"command": f"curl -H 'X-Token: {jwt}' https://api.example.com"}}])
    sessions, findings, _ = analyze([path], Policy())
    assert findings
    rendered = report_to_json(build_report(sessions, findings)) + report_to_markdown(build_report(sessions, findings))
    assert "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c" not in rendered


@pytest.mark.parametrize(
    "text",
    [
        "AccountKey=Eby8vdM02xNOcqFlqUwJPLlmEtlCDXJ1OUzFT50uSRZ6IFsuFq2UVErCz4I6tq==",
        "SharedAccessKey=Eby8vdM02xNOcqFlqUwJPLlmEtlCDXJ1OUzFT50uSRZ6IFsuFq2UVErCz4I6tq==",
        'storage_account_key = "Eby8vdM02xNOcqFlqUwJPLlmEtlCDXJ1OUzFT50uSRZ6IFsuFq2UVErCz4I6tq=="',
    ],
)
def test_cloud_account_key_assignments_are_masked(text):
    matches = find_secrets(text)
    assert any(m.name == "generic_credential_assignment" for m in matches)
    assert "Eby8vdM02xNOcqFlqUwJPLlmEtlCDXJ1OUzFT50uSRZ6IFsuFq2UVErCz4I6tq" not in mask_credentials(text)


@pytest.mark.parametrize(
    "text,secret",
    [
        ("password:\u00a0SuperSecretNBSP123", "SuperSecretNBSP123"),
        ("api_key\u00a0=\u00a0SuperSecretNBSP456", "SuperSecretNBSP456"),
        ("token=\u2003SuperSecretEmSpace789", "SuperSecretEmSpace789"),
    ],
)
def test_unicode_whitespace_boundaries_are_masked(text, secret):
    matches = find_secrets(text)
    assert matches
    masked = mask_credentials(text)
    assert secret not in masked


def test_long_input_redaction_is_bounded_and_safe():
    secret = "SuperSecretLongInput123456"
    text = "prefix " + ("A" * 50000) + f" password={secret} " + ("B" * 50000)
    masked = redact_text(text, around=text.find("password="))
    assert secret not in masked
    # Should not crash and should be bounded.
    assert len(masked) <= 400

@pytest.mark.parametrize("host", ["[::1]", "[broken", "example.org:bad"])
@pytest.mark.parametrize("separator", [")", "%40", "+", ":"])
def test_authority_boundaries(host, separator):
    secret = "SyntheticCanary99"
    text = f"postgres://user:{secret}{separator}tail@{host}/path"
    assert secret not in mask_credentials(text)
    assert secret not in mask_for_excerpts(text, [])[0]
