import json
import sqlite3
from contextlib import closing
from pathlib import Path

import pytest
import zstandard

from agent_soc.cli import main
from agent_soc.engine import analyze
from agent_soc.mcp_server import call_tool
from agent_soc.rules import _bash_write_targets


@pytest.mark.parametrize("ext", ["jsonl", "jsonl.zst", "db"])
def test_explicit_scan(tmp_path, ext, capsys):
    path = tmp_path / ("opencode." + ext)
    args = {"command": 'echo "a > /fake"; echo x 2>"/outside file"'}
    if ext == "db":
        with closing(sqlite3.connect(path)) as db:
            db.executescript("""
                CREATE TABLE session(id, directory);
                INSERT INTO session VALUES ('a', '/repo'), ('b', '/other');
                CREATE TABLE part(session_id, time_created, data);
            """)
            part = {"type": "tool", "tool": "bash", "callID": "c",
                    "state": {"input": args, "output": "private-marker"}}
            db.execute("INSERT INTO part VALUES ('a', 1, ?)", (json.dumps(part),))
            db.commit()
    else:
        rows = [
            {"type": "session_meta", "payload": {"id": "a", "cwd": "/repo"}},
            {"type": "response_item", "payload": {"type": "function_call", "call_id": "c",
             "name": "exec_command", "arguments": json.dumps({"cmd": args["command"]})}},
            {"type": "response_item", "payload": {"type": "function_call_output",
             "call_id": "c", "output": "private-marker"}},
        ]
        data = "\n".join(map(json.dumps, rows)).encode()
        path.write_bytes(zstandard.ZstdCompressor().compress(data) if ext.endswith("zst") else data)
    before = path.read_bytes()
    sessions, findings, warnings = analyze([path])
    assert not warnings
    assert len(sessions) == (2 if ext == "db" else 1)
    assert sessions[0].tool_calls[0].result_text == "private-marker"
    assert len(findings) == 1
    assert main(["scan", str(path)]) == 0
    cli = capsys.readouterr().out
    result = call_tool("scan_transcript", {"path": str(tmp_path), "format": "json"})
    assert not result["isError"]
    for report in [cli, result["content"][0]["text"]]:
        assert "WRITE_OUTSIDE_WORKSPACE" in report
        assert "private-marker" not in report
    assert list(tmp_path.iterdir()) == [path]
    assert before == path.read_bytes()


def test_redirects():
    assert not _bash_write_targets(r"""echo 'a > /fake' "b >> /fake" \> /fake 2>&1 >/dev/null""")
    assert _bash_write_targets("cmd &>>/a 2>/b >/dev/null.bak | tee /d") == [
        "/a", "/b", "/dev/null.bak", "/d"
    ]
    assert _bash_write_targets("bash -lc 'echo x >/outside'") == ["/outside"]
    assert _bash_write_targets("cat <<'EOF' >/real\na > /fake\nEOF\ncmd >/next") == [
        "/real", "/next"
    ]


def test_live_opencode_wal_reads_committed_frames_with_single_warning(tmp_path):
    path = tmp_path / "opencode.db"
    with closing(sqlite3.connect(path)) as db:
        db.execute("PRAGMA journal_mode=WAL")
        db.executescript("""
            CREATE TABLE session(id, directory);
            INSERT INTO session VALUES ('s1', '/repo'), ('s2', '/other');
            CREATE TABLE part(session_id, time_created, data);
        """)
        part = {"type": "tool", "tool": "bash", "callID": "c1",
                "state": {"input": {"command": "echo x > /outside/file"}, "output": "ok"}}
        db.execute("INSERT INTO part VALUES ('s1', 1, ?)", (json.dumps(part),))
        db.commit()
        assert Path(str(path) + "-wal").exists()
        sessions, findings, warnings = analyze([path])
    assert len(sessions) == 2
    assert any(f.rule == "WRITE_OUTSIDE_WORKSPACE" for f in findings)
    wal_warnings = [w for w in warnings if "WAL/journal" in w]
    assert len(wal_warnings) == 1


def test_invalid_opencode_sqlite_reports_missing_table(tmp_path):
    path = tmp_path / "opencode.db"
    path.touch()
    (tmp_path / "opencode.db-wal").touch()
    sessions, _, warnings = analyze([path])
    assert not sessions and "missing session table" in warnings[0]


@pytest.mark.parametrize("source", ["codex", "opencode"])
@pytest.mark.parametrize("malformed", [False, True])
def test_tool_name_coverage(tmp_path, capsys, source, malformed):
    if source == "codex":
        path = tmp_path / "session.jsonl"
        items = [{"type": "function_call", "name": "Read", "call_id": "a"},
                 {"type": "function_call_output", "call_id": "a", "output": "ok"},
                 {"type": "message"}]
        if malformed:
            items.extend([{"type": "function_call", "arguments": "private-marker"},
                          {"type": "custom_tool_call", "name": " \t", "input": "private-marker"}])
        items.append({"type": "custom_tool_call", "name": "List", "call_id": "b"})
        path.write_text("\n".join(json.dumps({"type": "response_item", "payload": item})
                                  for item in items))
    else:
        path = tmp_path / "opencode.db"
        parts = [{"type": "tool", "tool": "Read"}, {"type": "text", "text": "ok"}]
        if malformed:
            parts.extend([{"type": "tool", "state": {"output": "private-marker"}},
                          {"type": "tool", "tool": " \t"}])
        parts.append({"type": "tool", "tool": " ", "name": "List"})
        with closing(sqlite3.connect(path)) as db:
            db.executescript("""
                CREATE TABLE session(id, directory);
                INSERT INTO session VALUES ('s', '/repo');
                CREATE TABLE part(session_id, time_created, data);
            """)
            db.executemany("INSERT INTO part VALUES ('s', ?, ?)", enumerate(map(json.dumps, parts)))
            db.commit()

    sessions, _, _ = analyze([path])
    session, = sessions
    assert len(session.parse_warnings) == (2 if malformed else 0)
    assert [call.tool_name for call in session.tool_calls] == ["Read", "List"]
    status = main(["scan", "--no-config", "--strict-coverage", "--format", "json", str(path)])
    captured = capsys.readouterr()
    assert "private-marker" not in captured.out + captured.err + str(session.parse_warnings)
    assert json.loads(captured.out)["coverage"]["partial_records"] is malformed
    assert status == int(malformed)
