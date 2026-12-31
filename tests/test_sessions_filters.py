import json
import os
from pathlib import Path

from agent_soc.mcp_server import call_tool, handle_message


def _make_claude(tmp_path: Path) -> Path:
    claude = tmp_path / "claude"
    claude.mkdir()
    for name, mtime in [("alpha.jsonl", 100), ("beta.jsonl", 200), ("gamma.jsonl", 150)]:
        p = claude / name
        p.write_text("{}\n")
        os.utime(p, (mtime, mtime))
    return claude


def test_mcp_list_sessions_accepts_query_and_provider_aliases(tmp_path: Path) -> None:
    claude = _make_claude(tmp_path)

    # provider alias + query alias
    resp = handle_message(
        {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
         "params": {"name": "list_sessions", "arguments": {"provider": "claude", "query": "beta", "limit": 10}}},
        claude_dir_default=str(claude),
    )
    assert resp["result"]["isError"] is False
    rows = json.loads(resp["result"]["content"][0]["text"])["sessions"]
    assert [r["transcript"].rsplit("/", 1)[-1] for r in rows] == ["beta.jsonl"]
    assert all(r["source"] == "claude-code" for r in rows)


def test_mcp_scan_latest_accepts_provider_alias(tmp_path: Path) -> None:
    claude = _make_claude(tmp_path)
    # scan_latest uses source; provider alias should also work. The dummy files are not
    # parseable transcripts, but the call must get past source validation and attempt scan.
    result = call_tool("scan_latest", {"provider": "claude", "count": 1, "format": "json", "claude_dir": str(claude)})
    assert result["isError"] is True
    assert "invalid session source" not in result["content"][0]["text"]
    assert "no claude-code transcripts found" not in result["content"][0]["text"]


def test_mcp_list_sessions_rejects_empty_codex_dir_only_when_used(tmp_path: Path) -> None:
    claude = _make_claude(tmp_path)
    # codex_dir empty but source is claude-code should be fine
    result = call_tool("list_sessions", {"source": "claude-code", "codex_dir": "", "claude_dir": str(claude), "limit": 10})
    # call_tool returns isError True on exception; empty codex_dir is ignored for claude-only
    assert result["isError"] is False
    rows = json.loads(result["content"][0]["text"])["sessions"]
    assert len(rows) == 3
