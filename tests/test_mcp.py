from __future__ import annotations

import io
import json
import os
import subprocess
import sys
from pathlib import Path

from agent_soc.mcp_server import handle_message, serve

FIXTURES = Path(__file__).resolve().parent / "fixtures"


def _call(msg_id: int, method: str, params: dict | None = None) -> dict:
    return {"jsonrpc": "2.0", "id": msg_id, "method": method, "params": params or {}}


def test_initialize_and_tools_list() -> None:
    resp = handle_message(_call(1, "initialize", {"protocolVersion": "2024-11-05"}))
    assert resp["result"]["protocolVersion"] == "2024-11-05"
    assert resp["result"]["capabilities"]["tools"] == {"listChanged": False}
    assert resp["result"]["serverInfo"]["name"] == "agent-soc"

    assert handle_message({"jsonrpc": "2.0", "method": "notifications/initialized"}) is None
    assert handle_message({"jsonrpc": "2.0", "method": "notifications/whatever"}) is None

    resp = handle_message(_call(2, "tools/list"))
    names = {t["name"] for t in resp["result"]["tools"]}
    assert names == {"scan_transcript", "scan_latest", "list_sessions", "list_rules"}
    for tool in resp["result"]["tools"]:
        assert tool["description"]
        assert tool["inputSchema"]["type"] == "object"


def test_scan_transcript_tool_json_and_markdown() -> None:
    fixture = str(FIXTURES / "claude_code_suspicious.jsonl")
    resp = handle_message(
        _call(1, "tools/call", {"name": "scan_transcript", "arguments": {"path": fixture, "format": "json"}})
    )
    result = resp["result"]
    assert result["isError"] is False
    report = json.loads(result["content"][0]["text"])
    assert report["summary"]["findings"] > 0
    assert "sk-proj-AbCdEf1234567890XyZ9876543210" not in result["content"][0]["text"]

    resp = handle_message(
        _call(2, "tools/call", {"name": "scan_transcript", "arguments": {"path": fixture}})
    )
    text = resp["result"]["content"][0]["text"]
    assert text.startswith("# agent-soc session audit report")


def test_tool_errors_are_in_band() -> None:
    resp = handle_message(
        _call(1, "tools/call", {"name": "scan_transcript", "arguments": {"path": "/nonexistent/x.jsonl"}})
    )
    assert resp["result"]["isError"] is True
    assert "path not found" in resp["result"]["content"][0]["text"]

    resp = handle_message(_call(2, "tools/call", {"name": "scan_transcript", "arguments": {}}))
    assert resp["result"]["isError"] is True

    resp = handle_message(_call(3, "tools/call", {"name": "nope", "arguments": {}}))
    assert resp["result"]["isError"] is True

    resp = handle_message(_call(4, "tools/call", {"name": "scan_transcript", "arguments": {"path": str(FIXTURES / "claude_code_clean.jsonl"), "format": "xml"}}))
    assert resp["result"]["isError"] is True


def test_scan_latest_list_sessions_and_rules(tmp_path: Path) -> None:
    (tmp_path / "s.jsonl").write_text(
        (FIXTURES / "claude_code_suspicious.jsonl").read_text(encoding="utf-8"),
        encoding="utf-8",
    )
    resp = handle_message(
        _call(1, "tools/call", {"name": "scan_latest", "arguments": {"count": 1, "format": "json"}}),
        claude_dir_default=str(tmp_path),
    )
    result = resp["result"]
    assert result["isError"] is False
    report = json.loads(result["content"][0]["text"])
    assert report["summary"]["sessions_scanned"] == 1

    resp = handle_message(
        _call(2, "tools/call", {"name": "list_sessions", "arguments": {"limit": 5}}),
        claude_dir_default=str(tmp_path),
    )
    sessions = json.loads(resp["result"]["content"][0]["text"])["sessions"]
    assert len(sessions) == 1 and sessions[0]["transcript"].endswith("s.jsonl")

    resp = handle_message(
        _call(3, "tools/call", {"name": "scan_latest", "arguments": {}}),
        claude_dir_default=str(tmp_path / "none"),
    )
    assert resp["result"]["isError"] is True

    resp = handle_message(_call(4, "tools/call", {"name": "list_rules", "arguments": {}}))
    rules = json.loads(resp["result"]["content"][0]["text"])
    assert any(r["id"] == "DESTRUCTIVE_RM" for r in rules)


def test_scan_latest_and_list_sessions_multi_source(tmp_path: Path) -> None:
    import sqlite3
    from contextlib import closing

    claude_dir = tmp_path / "claude"
    codex_dir = tmp_path / "codex"
    oc_dir = tmp_path / "opencode"
    claude_dir.mkdir()
    codex_dir.mkdir()
    oc_dir.mkdir()

    claude_file = claude_dir / "c.jsonl"
    claude_file.write_text((FIXTURES / "claude_code_clean.jsonl").read_text(encoding="utf-8"), encoding="utf-8")
    os.utime(claude_file, (1_700_000_100, 1_700_000_100))

    codex_file = codex_dir / "rollout.jsonl"
    codex_file.write_text(
        json.dumps({"type": "session_meta", "payload": {"id": "cx1", "cwd": "/repo"}}) + "\n",
        encoding="utf-8",
    )
    os.utime(codex_file, (1_700_000_200, 1_700_000_200))

    oc_file = oc_dir / "opencode.db"
    with closing(sqlite3.connect(oc_file)) as db:
        db.executescript("CREATE TABLE session(id, directory); INSERT INTO session VALUES ('oc1', '/repo'); CREATE TABLE part(session_id, time_created, data);")
        db.commit()
    os.utime(oc_file, (1_700_000_300, 1_700_000_300))

    # Default stays claude-code.
    resp = handle_message(
        _call(1, "tools/call", {"name": "scan_latest", "arguments": {"format": "json", "codex_dir": str(codex_dir), "opencode_db": str(oc_dir)}}),
        claude_dir_default=str(claude_dir),
    )
    assert resp["result"]["isError"] is False
    report = json.loads(resp["result"]["content"][0]["text"])
    assert [s["source"] for s in report["sessions"]] == ["claude-code"]

    # Explicit codex and opencode and all.
    resp = handle_message(
        _call(2, "tools/call", {"name": "scan_latest", "arguments": {"source": "codex", "codex_dir": str(codex_dir), "format": "json"}}),
        claude_dir_default=str(claude_dir),
    )
    assert [s["source"] for s in json.loads(resp["result"]["content"][0]["text"])["sessions"]] == ["codex"]

    resp = handle_message(
        _call(3, "tools/call", {"name": "scan_latest", "arguments": {"source": "opencode", "opencode_db": str(oc_dir), "format": "json"}}),
        claude_dir_default=str(claude_dir),
    )
    assert [s["source"] for s in json.loads(resp["result"]["content"][0]["text"])["sessions"]] == ["opencode"]

    resp = handle_message(
        _call(4, "tools/call", {"name": "scan_latest", "arguments": {"source": "all", "count": 2, "codex_dir": str(codex_dir), "opencode_db": str(oc_dir), "format": "json"}}),
        claude_dir_default=str(claude_dir),
    )
    assert [s["source"] for s in json.loads(resp["result"]["content"][0]["text"])["sessions"]] == ["opencode", "codex"]

    # Explicit null codex_dir and invalid types/sources behave cleanly.
    resp = handle_message(
        _call(5, "tools/call", {"name": "list_sessions", "arguments": {"source": "claude-code", "codex_dir": None, "search": None}}),
        claude_dir_default=str(claude_dir),
    )
    assert resp["result"]["isError"] is False
    assert len(json.loads(resp["result"]["content"][0]["text"])["sessions"]) == 1

    for bad_args in (
        {"source": "bogus"},
        {"count": True},
        {"opencode_db": 123},
        {"codex_dir": 123},
    ):
        resp = handle_message(_call(6, "tools/call", {"name": "scan_latest", "arguments": bad_args}))
        assert resp["result"]["isError"] is True


def test_protocol_errors() -> None:
    resp = handle_message(_call(1, "unknown/method"))
    assert resp["error"]["code"] == -32601
    resp = handle_message(_call(2, "tools/call", {"arguments": {}}))
    assert resp["error"]["code"] == -32602
    resp = handle_message("not an object")
    assert resp["error"]["code"] == -32600


def test_serve_loop_with_stringio(tmp_path: Path) -> None:
    fixture = str(FIXTURES / "claude_code_clean.jsonl")
    messages = [
        _call(1, "initialize", {"protocolVersion": "2025-06-18"}),
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        _call(2, "tools/list"),
        _call(3, "tools/call", {"name": "scan_transcript", "arguments": {"path": fixture, "format": "json"}}),
    ]
    stdin = io.StringIO("\n".join(json.dumps(m) for m in messages) + "\nnot-json\n")
    stdout = io.StringIO()
    serve(stdin=stdin, stdout=stdout)
    responses = [json.loads(line) for line in stdout.getvalue().splitlines()]
    assert [r["id"] for r in responses] == [1, 2, 3, None]
    assert responses[0]["result"]["protocolVersion"] == "2025-06-18"
    assert responses[3]["error"]["code"] == -32700
    report = json.loads(responses[2]["result"]["content"][0]["text"])
    assert report["summary"]["findings"] == 0


def test_mcp_cli_subprocess() -> None:
    repo_root = Path(__file__).resolve().parent.parent
    env = dict(os.environ)
    env["PYTHONPATH"] = str(repo_root / "src") + os.pathsep + env.get("PYTHONPATH", "")
    payload = "\n".join(
        json.dumps(m)
        for m in (
            _call(1, "initialize", {"protocolVersion": "2024-11-05"}),
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
            _call(2, "tools/call", {"name": "list_rules", "arguments": {}}),
        )
    ) + "\n"
    proc = subprocess.run(
        [sys.executable, "-m", "agent_soc", "mcp"],
        input=payload,
        capture_output=True,
        text=True,
        cwd=repo_root,
        env=env,
        timeout=30,
    )
    assert proc.returncode == 0, proc.stderr
    lines = [json.loads(line) for line in proc.stdout.splitlines() if line.strip()]
    assert len(lines) == 2
    assert lines[0]["result"]["serverInfo"]["name"] == "agent-soc"
    assert lines[1]["result"]["isError"] is False
