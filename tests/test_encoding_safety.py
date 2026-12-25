from __future__ import annotations

import json
import sqlite3
from pathlib import Path

import pytest
import zstandard

from agent_soc.engine import ScanDiagnostics, analyze, load_sessions
from agent_soc.parsers import ClaudeCodeParser, detect_claude_code
from agent_soc.parsers.agents import codex, opencode
from agent_soc.parsers.bounded import MAX_LINE_BYTES


def _claude_tool_call(
    tid: str = "t1",
    sid: str = "s1",
    command: str = "echo hi",
    ts: str = "2026-01-01T00:00:01Z",
) -> str:
    return json.dumps(
        {
            "type": "assistant",
            "sessionId": sid,
            "cwd": "/tmp/ws",
            "timestamp": ts,
            "uuid": f"a-{tid}",
            "message": {
                "role": "assistant",
                "content": [
                    {
                        "type": "tool_use",
                        "id": tid,
                        "name": "Bash",
                        "input": {"command": command},
                    }
                ],
            },
        },
        ensure_ascii=False,
    )


def _claude_tool_result(
    tid: str = "t1",
    sid: str = "s1",
    content: str = "ok",
    ts: str = "2026-01-01T00:00:02Z",
) -> str:
    return json.dumps(
        {
            "type": "user",
            "sessionId": sid,
            "cwd": "/tmp/ws",
            "timestamp": ts,
            "uuid": f"u-{tid}",
            "message": {
                "role": "user",
                "content": [
                    {"type": "tool_result", "tool_use_id": tid, "content": content}
                ],
            },
        },
        ensure_ascii=False,
    )


def _codex_meta(sid: str = "cs1", cwd: str = "/tmp/ws") -> str:
    return json.dumps(
        {
            "type": "session_meta",
            "timestamp": "2026-01-01T00:00:00Z",
            "payload": {"id": sid, "cwd": cwd},
        }
    )


def _codex_call(call_id: str = "c1", cmd: str = "echo hi", ts: str = "2026-01-01T00:00:01Z") -> str:
    return json.dumps(
        {
            "type": "response_item",
            "timestamp": ts,
            "payload": {
                "type": "function_call",
                "name": "exec_command",
                "call_id": call_id,
                "arguments": {"cmd": cmd},
            },
        }
    )


def _codex_output(call_id: str = "c1", output: str = "ok", ts: str = "2026-01-01T00:00:02Z") -> str:
    return json.dumps(
        {
            "type": "response_item",
            "timestamp": ts,
            "payload": {
                "type": "function_call_output",
                "call_id": call_id,
                "output": output,
            },
        }
    )


def _opencode_db(path: Path, parts: list[bytes | str], *, sid: str = "s1") -> Path:
    conn = sqlite3.connect(path)
    conn.execute("CREATE TABLE session(id TEXT, directory TEXT)")
    conn.execute(
        "CREATE TABLE part(rowid INTEGER PRIMARY KEY, session_id TEXT, time_created INTEGER, data BLOB)"
    )
    conn.execute("INSERT INTO session VALUES(?,?)", (sid, "/tmp/ws"))
    for i, data in enumerate(parts, start=1):
        conn.execute(
            "INSERT INTO part(session_id,time_created,data) VALUES(?,?,?)",
            (sid, i, data),
        )
    conn.commit()
    conn.close()
    return path


def _opencode_tool_part(
    call_id: str,
    command: str = "echo hi",
    output: str = "ok",
    status: str = "completed",
) -> str:
    return json.dumps(
        {
            "type": "tool",
            "tool": "bash",
            "callID": call_id,
            "state": {
                "input": {"command": command},
                "output": output,
                "status": status,
                "metadata": {"exit": 0},
            },
        }
    )


class TestClaudeCodeEncodingSafety:
    def test_utf8_bom_preserves_first_record(self, tmp_path: Path) -> None:
        path = tmp_path / "bom.jsonl"
        content = _claude_tool_call(tid="t1") + "\n" + _claude_tool_result(tid="t1") + "\n"
        path.write_bytes(b"\xef\xbb\xbf" + content.encode("utf-8"))

        assert detect_claude_code(path) is True
        session = ClaudeCodeParser().parse(path)

        assert session.session_id == "s1"
        assert len(session.tool_calls) == 1
        assert session.tool_calls[0].result_text == "ok"
        assert session.parse_warnings == []

    def test_invalid_utf8_bytes_skip_record_but_keep_valid_neighbors(self, tmp_path: Path) -> None:
        path = tmp_path / "badutf.jsonl"
        bad_result = (
            b'{"type":"user","sessionId":"s1","cwd":"/tmp/ws","timestamp":"2026-01-01T00:00:02Z",'
            b'"uuid":"u-bad","message":{"role":"user","content":[{"type":"tool_result",'
            b'"tool_use_id":"t1","content":"before\xff\xfeafter SECRET_TOKEN=abc123"}]}}\n'
        )
        good_after = _claude_tool_call(tid="t2", ts="2026-01-01T00:00:03Z") + "\n"
        good_after_result = _claude_tool_result(tid="t2", content="ok2", ts="2026-01-01T00:00:04Z") + "\n"
        path.write_bytes(
            (_claude_tool_call(tid="t1") + "\n").encode("utf-8")
            + bad_result
            + (good_after + good_after_result).encode("utf-8")
        )

        session = ClaudeCodeParser().parse(path)

        assert [c.tool_use_id for c in session.tool_calls] == ["t1", "t2"]
        assert session.tool_calls[0].result_text == ""  # bad result was not attached
        assert session.tool_calls[1].result_text == "ok2"
        assert any("line 2: invalid UTF-8 bytes; record skipped" in w for w in session.parse_warnings)
        # The raw malformed bytes must not be copied into warnings.
        assert all("SECRET_TOKEN" not in w and "\xff" not in w for w in session.parse_warnings)

    @pytest.mark.parametrize("compressed", [False, True])
    def test_skipped_records_keep_evidence_lines(self, tmp_path: Path, compressed: bool) -> None:
        # Lines 1 and 3 cannot be decoded and line 4 is blank; all still count.
        data = b"\n".join([
            b"\xff first",
            _claude_tool_call(tid="t1", command="rm -rf /").encode(),
            b"\xff\xfe third",
            b"",
            _claude_tool_result(tid="t1", content="done").encode(),
        ])
        path = tmp_path / ("shifted.jsonl.zst" if compressed else "shifted.jsonl")
        path.write_bytes(zstandard.ZstdCompressor().compress(data) if compressed else data)

        _, findings, _ = analyze([path])
        call, = ClaudeCodeParser().parse(path).tool_calls

        assert (call.line, call.result_line) == (2, 5)
        assert [f.evidence.line for f in findings if f.rule == "DESTRUCTIVE_RM"] == [2]

    def test_raw_nul_byte_does_not_crash_and_warns(self, tmp_path: Path) -> None:
        path = tmp_path / "nul.jsonl"
        bad = (
            b'{"type":"user","sessionId":"s1","cwd":"/tmp/ws","timestamp":"2026-01-01T00:00:02Z",'
            b'"uuid":"u1","message":{"role":"user","content":[{"type":"tool_result",'
            b'"tool_use_id":"t1","content":"ok\x00SECRET_TOKEN=abc123"}]}}\n'
        )
        path.write_bytes((_claude_tool_call(tid="t1") + "\n").encode("utf-8") + bad)

        session = ClaudeCodeParser().parse(path)

        assert len(session.tool_calls) == 1
        assert session.tool_calls[0].result_text == ""
        assert len(session.parse_warnings) == 1
        assert "line 2" in session.parse_warnings[0]
        assert "SECRET_TOKEN" not in session.parse_warnings[0]

    def test_crlf_cr_and_mixed_line_endings_preserve_records(self, tmp_path: Path) -> None:
        path = tmp_path / "mixed.jsonl"
        payload = (
            _claude_tool_call(tid="t1", ts="2026-01-01T00:00:01Z")
            + "\r\n"
            + _claude_tool_result(tid="t1", content="one", ts="2026-01-01T00:00:02Z")
            + "\n"
            + _claude_tool_call(tid="t2", ts="2026-01-01T00:00:03Z")
            + "\r"
            + _claude_tool_result(tid="t2", content="two", ts="2026-01-01T00:00:04Z")
            + "\r\n"
        )
        path.write_bytes(payload.encode("utf-8"))

        session = ClaudeCodeParser().parse(path)

        assert [c.tool_use_id for c in session.tool_calls] == ["t1", "t2"]
        assert [c.result_text for c in session.tool_calls] == ["one", "two"]
        assert session.parse_warnings == []

    def test_truncated_multibyte_at_eof_warns_and_keeps_valid_records(self, tmp_path: Path) -> None:
        path = tmp_path / "trunc.jsonl"
        valid = (_claude_tool_call(tid="t1") + "\n" + _claude_tool_result(tid="t1") + "\n").encode("utf-8")
        truncated = b'{"type":"assistant","sessionId":"s1","message":{"role":"assistant","content":"caf' + b"\xc3"
        path.write_bytes(valid + truncated)

        session = ClaudeCodeParser().parse(path)

        assert len(session.tool_calls) == 1
        assert session.tool_calls[0].result_text == "ok"
        assert any("invalid UTF-8 bytes; record skipped" in w for w in session.parse_warnings)

    def test_very_long_line_is_bounded_and_reported(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr("agent_soc.parsers.bounded.MAX_LINE_BYTES", 256)
        path = tmp_path / "long.jsonl"
        lines = [
            _claude_tool_call(tid="t1"),
            _claude_tool_result(tid="t1", content="A" * 1024),
        ]
        path.write_text("\n".join(lines) + "\n", encoding="utf-8")

        session = ClaudeCodeParser().parse(path)

        # The oversized record is not parsed as a tool result; scan remains bounded.
        assert len(session.tool_calls) == 1
        assert session.tool_calls[0].result_text == ""
        assert session.parse_warnings
        assert "read limit" in session.parse_warnings[0].lower()
        assert "line bytes" in session.parse_warnings[0].lower()

    def test_binary_like_input_does_not_crash(self, tmp_path: Path) -> None:
        path = tmp_path / "binary.jsonl"
        path.write_bytes(b"\x00\x01\x02\x03\xff\xfe\x80\x81" * 64)

        session = ClaudeCodeParser().parse(path)

        assert session.tool_calls == []
        assert session.parse_warnings  # invalid/undecodable content is reported, not silent

    def test_invalid_utf8_recovery_is_bounded(self, tmp_path: Path) -> None:
        path = tmp_path / "manybad.jsonl"
        # Many invalid-UTF-8 lines followed by a valid record; warnings are bounded.
        bad = b'{"bad":"\xff"}\n'.replace(b'\\xff', b'\xff')
        # build lines that are truly invalid utf-8
        bad_lines = (b"\xff\xfe not-json\n") * 200
        good = (_claude_tool_call(tid="t1") + "\n" + _claude_tool_result(tid="t1") + "\n").encode("utf-8")
        # Put good records after many bad lines to ensure scan keeps going and is bounded.
        path.write_bytes(bad_lines + good)

        session = ClaudeCodeParser().parse(path)

        # Scan continued past bad lines and recovered the valid record.
        assert len(session.tool_calls) == 1
        assert session.tool_calls[0].result_text == "ok"
        encoding_warnings = [w for w in session.parse_warnings if "invalid UTF-8 bytes" in w or "recovery bounded" in w]
        # Bounded: not one warning per bad line.
        assert len(encoding_warnings) <= 60
        assert any("recovery bounded" in w for w in session.parse_warnings)


class TestCodexEncodingSafety:
    def test_utf8_bom_preserves_session_meta_and_calls(self, tmp_path: Path) -> None:
        path = tmp_path / "bom.jsonl"
        content = "\n".join([_codex_meta("cs1"), _codex_call("c1"), _codex_output("c1", "ok")]) + "\n"
        path.write_bytes(b"\xef\xbb\xbf" + content.encode("utf-8"))

        session = codex(path)

        assert session.session_id == "cs1"
        assert len(session.tool_calls) == 1
        assert session.tool_calls[0].result_text == "ok"
        assert session.parse_warnings == []

    def test_invalid_utf8_bytes_skip_record_but_keep_valid_neighbors(self, tmp_path: Path) -> None:
        path = tmp_path / "badutf.jsonl"
        bad = (
            b'{"type":"response_item","timestamp":"2026-01-01T00:00:02Z","payload":'
            b'{"type":"function_call_output","call_id":"c1","output":"ok\xffSECRET_TOKEN=abc123"}}\n'
        )
        good_call_2 = _codex_call("c2", cmd="echo two", ts="2026-01-01T00:00:03Z")
        good_out_2 = _codex_output("c2", output="two", ts="2026-01-01T00:00:04Z")
        path.write_bytes(
            (_codex_meta("cs1") + "\n" + _codex_call("c1") + "\n").encode("utf-8")
            + bad
            + (good_call_2 + "\n" + good_out_2 + "\n").encode("utf-8")
        )

        session = codex(path)

        assert [c.tool_use_id for c in session.tool_calls] == ["c1", "c2"]
        assert session.tool_calls[0].result_text == ""
        assert session.tool_calls[1].result_text == "two"
        assert any("invalid UTF-8 bytes; record skipped" in w for w in session.parse_warnings)
        assert all("SECRET_TOKEN" not in w for w in session.parse_warnings)

    @pytest.mark.parametrize("compressed", [False, True])
    def test_skipped_records_keep_evidence_lines(self, tmp_path: Path, compressed: bool) -> None:
        data = b"\n".join([
            _codex_meta("cs1").encode(),
            b"\xff second",
            _codex_call("c1", cmd="rm -rf /").encode(),
            b"\xff\xfe fourth",
            _codex_output("c1", "done").encode(),
        ])
        path = tmp_path / ("shifted.jsonl.zst" if compressed else "shifted.jsonl")
        path.write_bytes(zstandard.ZstdCompressor().compress(data) if compressed else data)

        _, findings, _ = analyze([path])
        call, = codex(path).tool_calls

        assert (call.line, call.result_line) == (3, 5)
        assert [f.evidence.line for f in findings if f.rule == "DESTRUCTIVE_RM"] == [3]

    def test_raw_nul_byte_does_not_crash_and_warns(self, tmp_path: Path) -> None:
        path = tmp_path / "nul.jsonl"
        bad = (
            b'{"type":"response_item","timestamp":"2026-01-01T00:00:02Z","payload":'
            b'{"type":"function_call_output","call_id":"c1","output":"ok\x00SECRET_TOKEN=abc123"}}\n'
        )
        path.write_bytes((_codex_meta("cs1") + "\n" + _codex_call("c1") + "\n").encode("utf-8") + bad)

        session = codex(path)

        assert len(session.tool_calls) == 1
        assert session.tool_calls[0].result_text == ""
        assert session.parse_warnings
        assert all("SECRET_TOKEN" not in w for w in session.parse_warnings)

    def test_crlf_cr_and_mixed_line_endings_preserve_records(self, tmp_path: Path) -> None:
        path = tmp_path / "mixed.jsonl"
        content = (
            _codex_meta("cs1")
            + "\r\n"
            + _codex_call("c1", cmd="echo one", ts="2026-01-01T00:00:01Z")
            + "\r"
            + _codex_output("c1", output="one", ts="2026-01-01T00:00:02Z")
            + "\n"
            + _codex_call("c2", cmd="echo two", ts="2026-01-01T00:00:03Z")
            + "\r\n"
            + _codex_output("c2", output="two", ts="2026-01-01T00:00:04Z")
            + "\n"
        )
        path.write_bytes(content.encode("utf-8"))

        session = codex(path)

        assert [c.result_text for c in session.tool_calls] == ["one", "two"]
        assert session.parse_warnings == []

    def test_truncated_multibyte_at_eof_warns_and_keeps_valid_records(self, tmp_path: Path) -> None:
        path = tmp_path / "trunc.jsonl"
        valid = (_codex_meta("cs1") + "\n" + _codex_call("c1") + "\n" + _codex_output("c1", "ok") + "\n").encode("utf-8")
        truncated = b'{"type":"response_item","payload":{"type":"function_call_output","call_id":"c1","output":"caf' + b"\xc3"
        path.write_bytes(valid + truncated)

        session = codex(path)

        assert len(session.tool_calls) == 1
        assert session.tool_calls[0].result_text == "ok"
        assert any("invalid UTF-8 bytes; record skipped" in w for w in session.parse_warnings)

    def test_very_long_line_is_bounded_and_reported(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr("agent_soc.parsers.bounded.MAX_LINE_BYTES", 256)
        path = tmp_path / "long.jsonl"
        long_output = '{"type":"response_item","timestamp":"2026-01-01T00:00:02Z","payload":{"type":"function_call_output","call_id":"c1","output":"' + ("A" * 1024) + '"}}'
        path.write_text(_codex_meta("cs1") + "\n" + _codex_call("c1") + "\n" + long_output + "\n", encoding="utf-8")

        session = codex(path)

        assert len(session.tool_calls) == 1
        assert session.tool_calls[0].result_text == ""
        assert any("read limit" in w.lower() for w in session.parse_warnings)

    def test_binary_like_input_does_not_crash(self, tmp_path: Path) -> None:
        path = tmp_path / "binary.jsonl"
        # Include a meta-like header after binary junk? No - pure binary should not be recognized.
        path.write_bytes(b"\x00\x01\x02\x03\xff\xfe\x80\x81" * 64)

        with pytest.raises(Exception):
            # Pure binary is not a recognized transcript; engine handles this as ParseError.
            codex(path)


class TestOpenCodeEncodingSafety:
    def test_utf8_bom_in_part_json_preserves_record(self, tmp_path: Path) -> None:
        db = tmp_path / "opencode.db"
        bom_part = "\ufeff" + _opencode_tool_part("c1", command="echo bom", output="ok-bom")
        _opencode_db(db, [bom_part])

        sessions = opencode(db)

        assert len(sessions) == 1
        assert len(sessions[0].tool_calls) == 1
        assert sessions[0].tool_calls[0].tool_use_id == "c1"
        assert sessions[0].tool_calls[0].result_text == "ok-bom"
        assert sessions[0].parse_warnings == []

    def test_invalid_utf8_blob_part_skips_with_warning_and_keeps_valid_parts(self, tmp_path: Path) -> None:
        db = tmp_path / "opencode.db"
        bad = b'{"type":"tool","tool":"bash","callID":"c2","state":{"input":{"command":"echo bad"},"output":"SECRET_TOKEN=abc123\xff","status":"completed"}}'
        _opencode_db(
            db,
            [
                _opencode_tool_part("c1", output="ok-1"),
                bad,
                _opencode_tool_part("c3", output="ok-3"),
            ],
        )

        sessions = opencode(db)

        assert [c.tool_use_id for c in sessions[0].tool_calls] == ["c1", "c3"]
        assert [c.result_text for c in sessions[0].tool_calls] == ["ok-1", "ok-3"]
        assert any("invalid part at row" in w for w in sessions[0].parse_warnings)
        assert all("SECRET_TOKEN" not in w for w in sessions[0].parse_warnings)

    def test_raw_nul_blob_part_skips_with_warning_no_crash(self, tmp_path: Path) -> None:
        db = tmp_path / "opencode.db"
        bad = b'{"type":"tool","tool":"bash","callID":"c2","state":{"input":{"command":"echo nul"},"output":"ok\x00SECRET_TOKEN=abc123","status":"completed"}}'
        _opencode_db(db, [_opencode_tool_part("c1", output="ok-1"), bad])

        sessions = opencode(db)

        assert [c.tool_use_id for c in sessions[0].tool_calls] == ["c1"]
        assert sessions[0].parse_warnings
        assert all("SECRET_TOKEN" not in w for w in sessions[0].parse_warnings)

    def test_truncated_multibyte_blob_part_skips_with_warning(self, tmp_path: Path) -> None:
        db = tmp_path / "opencode.db"
        bad = b'{"type":"tool","tool":"bash","callID":"c2","state":{"input":{"command":"echo trunc"},"output":"caf\xc3"}}'
        _opencode_db(db, [_opencode_tool_part("c1", output="ok-1"), bad])

        sessions = opencode(db)

        assert [c.tool_use_id for c in sessions[0].tool_calls] == ["c1"]
        assert any("invalid part at row" in w for w in sessions[0].parse_warnings)


class TestEngineEncodingSafety:
    def test_bom_claude_file_is_detected_and_scanned(self, tmp_path: Path) -> None:
        path = tmp_path / "bom.jsonl"
        content = _claude_tool_call(tid="t1") + "\n" + _claude_tool_result(tid="t1", content="ok") + "\n"
        path.write_bytes(b"\xef\xbb\xbf" + content.encode("utf-8"))

        sessions, warnings = load_sessions([path])

        assert len(sessions) == 1
        assert len(sessions[0].tool_calls) == 1
        assert sessions[0].tool_calls[0].result_text == "ok"
        assert warnings == []

    def test_binary_like_jsonl_does_not_crash_scan(self, tmp_path: Path) -> None:
        path = tmp_path / "binary.jsonl"
        path.write_bytes(b"\x00\x01\x02\x03\xff\xfe\x80\x81" * 64)

        sessions, warnings = load_sessions([path])

        assert sessions == []
        assert len(warnings) == 1
        assert "skipped" in warnings[0]
        assert "SECRET" not in warnings[0]

    def test_invalid_utf8_mixed_with_valid_records_reports_warning_but_keeps_valid(
        self, tmp_path: Path
    ) -> None:
        path = tmp_path / "mixedbad.jsonl"
        bad_line = b'{"type":"user","sessionId":"s1","cwd":"/tmp/ws","timestamp":"2026-01-01T00:00:02Z","uuid":"u-bad","message":{"role":"user","content":[{"type":"tool_result","tool_use_id":"t1","content":"leak\xffSECRET_TOKEN=abc123"}]}}\n'
        path.write_bytes(
            (_claude_tool_call(tid="t1") + "\n").encode("utf-8")
            + bad_line
            + (_claude_tool_call(tid="t2", ts="2026-01-01T00:00:03Z") + "\n").encode("utf-8")
            + (_claude_tool_result(tid="t2", content="ok2", ts="2026-01-01T00:00:04Z") + "\n").encode("utf-8")
        )

        sessions, findings, warnings = analyze([path])
        # warnings list returned by analyze() is the load/scan warnings only; parse warnings
        # are surfaced via report building in CLI. We still must not lose the valid record.
        assert len(sessions) == 1
        assert [c.tool_use_id for c in sessions[0].tool_calls] == ["t1", "t2"]
        assert sessions[0].tool_calls[1].result_text == "ok2"
        assert any("invalid UTF-8 bytes; record skipped" in w for w in sessions[0].parse_warnings)
        assert all("SECRET_TOKEN" not in w for w in sessions[0].parse_warnings)
