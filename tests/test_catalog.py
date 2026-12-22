import json
import os

from agent_soc.cli import main
from agent_soc.engine import load_sessions
from agent_soc.mcp_server import call_tool


def test_search_before_global_limit(tmp_path, capsys):
    claude = tmp_path / "claude"
    codex = tmp_path / "codex"
    claude.mkdir()
    codex.mkdir()
    for index, path in enumerate([
        claude / "match.jsonl", codex / "MATCH.jsonl.zst",
        codex / "other.jsonl", claude / "match.jsonl.record",
    ]):
        path.write_text("private-marker")
        os.utime(path, (index, index))

    args = dict(claude_dir=str(claude), codex_dir=str(codex),
                search="Match", source="all", limit=1)
    assert main(["sessions", "--json", "--source", "all", "--search", "Match",
                 "--claude-dir", str(claude), "--codex-dir", str(codex), "--limit", "1"]) == 0
    rows = json.loads(capsys.readouterr().out)["sessions"]
    assert len(rows) == 1 and rows[0]["source"] == "codex"
    assert rows[0]["transcript"].endswith("MATCH.jsonl.zst")
    result = call_tool("list_sessions", args)
    assert json.loads(result["content"][0]["text"])["sessions"] == rows
    result = call_tool("list_sessions", dict(args, search="private-marker"))
    assert json.loads(result["content"][0]["text"])["sessions"] == []


def test_malformed_record_does_not_hide_next_session(tmp_path):
    bad = tmp_path / "bad.jsonl"
    bad.write_text('{"type": []}\n')
    good = tmp_path / "good.jsonl"
    good.write_text('{"type":"session_meta","payload":{"id":"valid"}}\n')
    sessions, warnings = load_sessions([bad, good])
    assert [session.session_id for session in sessions] == ["valid"]
    assert len(warnings) == 1 and "bad.jsonl" in warnings[0]
