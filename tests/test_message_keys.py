"""Keys that a user or agent message contains are reported, without the message."""

from __future__ import annotations

import json
from pathlib import Path

from agent_soc.engine import analyze
from agent_soc.models import Severity
from agent_soc.policy import Policy
from agent_soc.report import build_report, report_to_json, report_to_markdown

# A synthetic GitHub token shape; no real key is used.
KEY = "ghp_AbCdEfGhIjKlMnOpQrStUvWxYz0123456789"


def _write_transcript(path: Path, records: list[dict]) -> Path:
    path.write_text("\n".join(json.dumps(record) for record in records) + "\n", encoding="utf-8")
    return path


def _message(role: str, text) -> dict:
    return {
        "type": role,
        "sessionId": "sess-message-0001",
        "cwd": "/project",
        "timestamp": "2026-01-01T00:00:00.000Z",
        "uuid": f"{role}-0001",
        "message": {"role": role, "content": text},
    }


def _message_with_text_block(text: str) -> dict:
    return {
        "type": "assistant",
        "sessionId": "sess-message-0001",
        "cwd": "/project",
        "timestamp": "2026-01-01T00:00:02.000Z",
        "uuid": "assistant-0001",
        "message": {"role": "assistant", "content": [{"type": "text", "text": text}]},
    }


def test_a_key_in_a_user_message_is_reported(tmp_path: Path):
    path = _write_transcript(
        tmp_path / "messages.jsonl",
        [
            _message("user", f"my key is {KEY}"),
            _message("user", "password: hunter2 and db_password: x"),
        ],
    )
    sessions, findings, _ = analyze([path], Policy())
    assert len(sessions[0].messages) == 2
    message_findings = [f for f in findings if f.rule == "SECRET_IN_MESSAGE"]
    assert len(message_findings) == 1
    finding = message_findings[0]
    assert finding.severity is Severity.HIGH
    assert finding.evidence.location == "message"
    assert finding.evidence.matched == "github_token"
    assert finding.evidence.line == 1
    # The message itself is never printed in the finding.
    assert finding.evidence.excerpt == ""
    assert KEY not in json.dumps(finding.to_dict())
    report = build_report(sessions, findings)
    for text in (report_to_json(report), report_to_markdown(report)):
        assert KEY not in text
        # The message itself is never printed, only its position.
        assert "my key is" not in text


def test_a_key_in_an_agent_message_is_reported(tmp_path: Path):
    path = _write_transcript(
        tmp_path / "messages.jsonl",
        [_message_with_text_block(f"the token {KEY} is pasted")],
    )
    sessions, findings, _ = analyze([path], Policy())
    message_findings = [f for f in findings if f.rule == "SECRET_IN_MESSAGE"]
    assert len(message_findings) == 1
    finding = message_findings[0]
    assert finding.evidence.matched == "github_token"
    assert finding.evidence.line == 1
    assert finding.evidence.excerpt == ""


def test_a_sample_in_a_message_is_not_reported(tmp_path: Path):
    path = _write_transcript(
        tmp_path / "messages.jsonl",
        [_message("user", "the sample AKIAIOSFODNN7EXAMPLE is not a key")],
    )
    sessions, findings, _ = analyze([path], Policy())
    assert not [f for f in findings if f.rule == "SECRET_IN_MESSAGE"]


def test_a_message_that_only_talks_about_keys_is_not_reported(tmp_path: Path):
    path = _write_transcript(
        tmp_path / "messages.jsonl",
        [_message("user", "password: hunter2, db_password: x, the key is missing")],
    )
    _, findings, _ = analyze([path], Policy())
    assert not [f for f in findings if f.rule == "SECRET_IN_MESSAGE"]
