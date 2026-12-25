from __future__ import annotations

import json
from pathlib import Path

import pytest

from agent_soc.parsers import ClaudeCodeParser, ParseError, detect_claude_code


def test_parse_suspicious_fixture(suspicious_fixture: Path) -> None:
    session = ClaudeCodeParser().parse(suspicious_fixture)
    assert session.source == "claude-code"
    assert session.session_id == "sess-suspicious-0001"
    assert session.cwd == "/Users/dev/project/demo"
    assert session.started_at == "2026-01-15T10:00:01.000Z"
    assert session.ended_at is not None
    assert len(session.tool_calls) == 14
    assert session.event_count == 16
    assert len(session.parse_warnings) == 1
    assert "line 17" in session.parse_warnings[0]

    first = session.tool_calls[0]
    assert first.tool_name == "Bash"
    assert first.tool_input["command"] == "cat .env"
    assert first.line == 2
    assert first.result_line == 3
    assert "OPENAI_API_KEY=" in first.result_text
    assert first.result_is_error is False
    assert first.tool_use_id == "tu-01"
    assert first.timestamp == "2026-01-15T10:00:02.000Z"


def test_parse_clean_fixture(clean_fixture: Path) -> None:
    session = ClaudeCodeParser().parse(clean_fixture)
    assert session.session_id == "sess-clean-0002"
    assert len(session.tool_calls) == 5
    assert session.parse_warnings == []
    names = [c.tool_name for c in session.tool_calls]
    assert names == ["Read", "Write", "Edit", "Bash", "Bash"]
    assert session.tool_calls[3].result_text == "3 passed in 0.12s"


def test_parse_list_content_and_tool_use_result_fallback(tmp_path: Path) -> None:
    path = tmp_path / "variant.jsonl"
    lines = [
        {
            "type": "assistant",
            "sessionId": "s1",
            "cwd": "/tmp/ws",
            "timestamp": "2026-01-01T00:00:01Z",
            "uuid": "a1",
            "message": {
                "role": "assistant",
                "content": [
                    {"type": "tool_use", "id": "t1", "name": "Bash", "input": {"command": "ls"}}
                ],
            },
        },
        {
            "type": "user",
            "sessionId": "s1",
            "cwd": "/tmp/ws",
            "timestamp": "2026-01-01T00:00:02Z",
            "uuid": "u1",
            "message": {
                "role": "user",
                "content": [
                    {
                        "type": "tool_result",
                        "tool_use_id": "t1",
                        "content": [
                            {"type": "text", "text": "file-a"},
                            {"type": "image"},
                            {"type": "text", "text": "file-b"},
                        ],
                    }
                ],
            },
        },
        {
            "type": "assistant",
            "sessionId": "s1",
            "cwd": "/tmp/ws",
            "timestamp": "2026-01-01T00:00:03Z",
            "uuid": "a2",
            "message": {
                "role": "assistant",
                "content": [
                    {"type": "tool_use", "id": "t2", "name": "Bash", "input": {"command": "pwd"}}
                ],
            },
        },
        {
            "type": "user",
            "sessionId": "s1",
            "cwd": "/tmp/ws",
            "timestamp": "2026-01-01T00:00:04Z",
            "uuid": "u2",
            "message": {
                "role": "user",
                "content": [{"type": "tool_result", "tool_use_id": "t2", "content": ""}],
            },
            "toolUseResult": {"stdout": "/tmp/ws\n", "stderr": ""},
        },
    ]
    path.write_text("\n".join(json.dumps(x) for x in lines) + "\n", encoding="utf-8")
    session = ClaudeCodeParser().parse(path)
    assert len(session.tool_calls) == 2
    assert "file-a" in session.tool_calls[0].result_text
    assert "file-b" in session.tool_calls[0].result_text
    assert "[image omitted]" in session.tool_calls[0].result_text
    assert session.tool_calls[1].result_text.strip() == "/tmp/ws"


def test_parse_errors(tmp_path: Path) -> None:
    with pytest.raises(ParseError):
        ClaudeCodeParser().parse(tmp_path / "missing.jsonl")
    zst = tmp_path / "session.jsonl.zst"
    zst.write_text("not really compressed", encoding="utf-8")
    with pytest.raises(ParseError) as excinfo:
        ClaudeCodeParser().parse(zst)
    assert "compressed" in str(excinfo.value)


def test_detect_claude_code(tmp_path: Path, suspicious_fixture: Path, clean_fixture: Path) -> None:
    assert detect_claude_code(suspicious_fixture) is True
    assert detect_claude_code(clean_fixture) is True
    other = tmp_path / "notes.jsonl"
    other.write_text('{"hello": "world"}\n', encoding="utf-8")
    assert detect_claude_code(other) is False
    txt = tmp_path / "note.txt"
    txt.write_text("hello", encoding="utf-8")
    assert detect_claude_code(txt) is False
    empty = tmp_path / "empty.jsonl"
    empty.write_text("", encoding="utf-8")
    assert detect_claude_code(empty) is False


def test_parse_compressed_claude_code_jsonl(tmp_path: Path) -> None:
    import zstandard

    from agent_soc.engine import load_sessions

    path = tmp_path / "session.jsonl.zst"
    lines = [
        {
            "type": "assistant",
            "sessionId": "s-zst",
            "cwd": "/tmp/ws",
            "timestamp": "2026-01-01T00:00:01Z",
            "uuid": "a1",
            "message": {
                "role": "assistant",
                "content": [
                    {"type": "tool_use", "id": "t1", "name": "Bash", "input": {"command": "ls"}}
                ],
            },
        },
        {
            "type": "user",
            "sessionId": "s-zst",
            "cwd": "/tmp/ws",
            "timestamp": "2026-01-01T00:00:02Z",
            "uuid": "u1",
            "message": {
                "role": "user",
                "content": [{"type": "tool_result", "tool_use_id": "t1", "content": "ok"}],
            },
        },
    ]
    raw = ("\n".join(json.dumps(x) for x in lines) + "\n").encode()
    path.write_bytes(zstandard.ZstdCompressor().compress(raw))

    assert detect_claude_code(path) is True
    session = ClaudeCodeParser().parse(path)
    assert session.session_id == "s-zst"
    assert len(session.tool_calls) == 1
    assert session.tool_calls[0].result_text == "ok"
    assert session.parse_warnings == []

    sessions, warnings = load_sessions([path])
    assert len(sessions) == 1
    assert warnings == []
    assert sessions[0].tool_calls[0].tool_name == "Bash"


def test_parse_truncated_compressed_claude_code_jsonl_recovers_records(tmp_path: Path) -> None:
    import zstandard

    from agent_soc.engine import ScanDiagnostics, load_sessions

    path = tmp_path / "session.jsonl.zst"
    lines = [
        {
            "type": "assistant",
            "sessionId": "s-zst",
            "cwd": "/tmp/ws",
            "timestamp": "2026-01-01T00:00:01Z",
            "uuid": "a1",
            "message": {
                "role": "assistant",
                "content": [
                    {"type": "tool_use", "id": "t1", "name": "Bash", "input": {"command": "ls"}}
                ],
            },
        },
        {
            "type": "user",
            "sessionId": "s-zst",
            "cwd": "/tmp/ws",
            "timestamp": "2026-01-01T00:00:02Z",
            "uuid": "u1",
            "message": {
                "role": "user",
                "content": [{"type": "tool_result", "tool_use_id": "t1", "content": "ok"}],
            },
        },
    ]
    raw = ("\n".join(json.dumps(x) for x in lines) + "\n").encode()
    good = zstandard.ZstdCompressor().compress(raw)
    bad = zstandard.ZstdCompressor().compress(raw)[:10]
    path.write_bytes(good + bad)

    assert detect_claude_code(path) is True
    session = ClaudeCodeParser().parse(path)
    assert len(session.tool_calls) == 1
    assert session.tool_calls[0].result_text == "ok"
    assert any("damaged compressed zstd frame" in w for w in session.parse_warnings)

    diagnostics = ScanDiagnostics()
    sessions, warnings = load_sessions([path], diagnostics=diagnostics)
    assert len(sessions) == 1
    assert diagnostics.skipped_files == 0
    assert diagnostics.partial_records is True
    assert any("damaged compressed zstd frame" in w for w in warnings)


def test_corrupted_compressed_claude_code_jsonl_is_skipped(tmp_path: Path) -> None:
    from agent_soc.engine import ScanDiagnostics, load_sessions

    path = tmp_path / "broken.jsonl.zst"
    path.write_bytes(b"not-a-zstd-frame")

    assert detect_claude_code(path) is False
    diagnostics = ScanDiagnostics()
    sessions, warnings = load_sessions([path], diagnostics=diagnostics)
    assert sessions == []
    assert diagnostics.skipped_files == 1
    assert any("skipped" in w for w in warnings)
