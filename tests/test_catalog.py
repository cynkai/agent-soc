import json
import os
import sqlite3
from contextlib import closing
from pathlib import Path

from agent_soc.catalog import default_opencode_db, list_sessions, resolve_opencode_db_paths
from agent_soc.cli import main
from agent_soc.engine import load_sessions
from agent_soc.mcp_server import call_tool


def _make_opencode_db(path, sid="s1"):
    with closing(sqlite3.connect(path)) as db:
        db.executescript("""
            CREATE TABLE session(id, directory);
            CREATE TABLE part(session_id, time_created, data);
        """)
        db.execute("INSERT INTO session VALUES (?, '/repo')", (sid,))
        part = {"type": "tool", "tool": "bash", "callID": "c1",
                "state": {"input": {"command": "echo x > /outside/file"}, "output": "secret-marker"}}
        db.execute("INSERT INTO part VALUES (?, 1, ?)", (sid, json.dumps(part)))
        db.commit()


def test_search_before_global_limit(tmp_path, capsys):
    claude = tmp_path / "claude"
    codex = tmp_path / "codex"
    opencode_dir = tmp_path / "opencode"
    claude.mkdir()
    codex.mkdir()
    opencode_dir.mkdir()
    oc_db = opencode_dir / "match-backup.sqlite"
    _make_opencode_db(oc_db)
    for index, path in enumerate([
        claude / "match.jsonl", codex / "MATCH.jsonl.zst",
        codex / "other.jsonl", claude / "match.jsonl.record",
    ]):
        path.write_text("private-marker")
        os.utime(path, (index, index))
    os.utime(oc_db, (10, 10))
    (opencode_dir / "match-backup.sqlite-wal").write_text("sidecar")

    args = dict(claude_dir=str(claude), codex_dir=str(codex),
                opencode_db=str(opencode_dir), search="Match", source="all", limit=2)
    assert main(["sessions", "--json", "--source", "all", "--search", "Match",
                 "--claude-dir", str(claude), "--codex-dir", str(codex),
                 "--opencode-db", str(opencode_dir), "--limit", "2"]) == 0
    rows = json.loads(capsys.readouterr().out)["sessions"]
    assert [(r["source"], r["transcript"].endswith(("match-backup.sqlite", "MATCH.jsonl.zst"))) for r in rows] == [
        ("opencode", True),
        ("codex", True),
    ]
    result = call_tool("list_sessions", args)
    assert json.loads(result["content"][0]["text"])["sessions"] == rows
    result = call_tool("list_sessions", dict(args, search="private-marker"))
    assert json.loads(result["content"][0]["text"])["sessions"] == []


def test_default_opencode_db_prefers_xdg(tmp_path, monkeypatch):
    xdg_root = tmp_path / "xdg"
    xdg_db = xdg_root / "opencode" / "opencode.db"
    xdg_db.parent.mkdir(parents=True)
    _make_opencode_db(xdg_db)
    monkeypatch.setenv("XDG_DATA_HOME", str(xdg_root))
    assert default_opencode_db() == xdg_db
    assert resolve_opencode_db_paths() == [xdg_db]

    # Relative XDG_DATA_HOME should be ignored.
    monkeypatch.setenv("XDG_DATA_HOME", "relative/path")
    assert default_opencode_db() != Path("relative/path/opencode/opencode.db")


def test_list_sessions_expands_tilde_claude_dir(tmp_path, monkeypatch):
    home = tmp_path / "home"
    claude = home / ".claude" / "projects"
    claude.mkdir(parents=True)
    (claude / "a.jsonl").write_text("{}\n")
    monkeypatch.setenv("HOME", str(home))
    rows = list_sessions("~/.claude/projects", source="claude-code")
    assert len(rows) == 1 and rows[0]["source"] == "claude-code"


def test_malformed_record_does_not_hide_next_session(tmp_path):
    bad = tmp_path / "bad.jsonl"
    bad.write_text('{"type": []}\n')
    good = tmp_path / "good.jsonl"
    good.write_text('{"type":"session_meta","payload":{"id":"valid"}}\n')
    sessions, warnings = load_sessions([bad, good])
    assert [session.session_id for session in sessions] == ["valid"]
    assert len(warnings) == 1 and "bad.jsonl" in warnings[0]

def test_list_sessions_dedupes_hardlinks(tmp_path):
    claude = tmp_path / "claude"
    claude.mkdir()
    original = claude / "a.jsonl"
    original.write_text("{}\n")
    os.utime(original, (100, 100))
    alias_dir = claude / "nested"
    alias_dir.mkdir()
    os.link(original, alias_dir / "a-link.jsonl")

    rows = list_sessions(str(claude), source="claude-code")
    assert len(rows) == 1
    assert rows[0]["transcript"].endswith("a.jsonl") or rows[0]["transcript"].endswith("a-link.jsonl")


def test_list_sessions_source_aliases_and_casefold(tmp_path):
    claude = tmp_path / "claude"
    codex = tmp_path / "codex"
    claude.mkdir()
    codex.mkdir()
    (claude / "a.jsonl").write_text("{}\n")
    (codex / "r.jsonl").write_text("{}\n")
    os.utime(claude / "a.jsonl", (100, 100))
    os.utime(codex / "r.jsonl", (200, 200))

    assert [r["source"] for r in list_sessions(str(claude), source="claude")] == ["claude-code"]
    assert [r["source"] for r in list_sessions(str(claude), source="Claude_Code")] == ["claude-code"]
    rows = list_sessions(str(claude), source="all", codex_dir=str(codex), opencode_db=str(tmp_path / "no-opencode.db"))
    assert [r["source"] for r in rows] == ["codex", "claude-code"]


def test_list_sessions_ignores_unused_source_roots(tmp_path):
    claude = tmp_path / "claude"
    claude.mkdir()
    (claude / "a.jsonl").write_text("{}\n")
    # Unused codex/opencode settings should not block claude-only listing.
    rows = list_sessions(str(claude), source="claude-code", codex_dir="", opencode_db="")
    assert len(rows) == 1 and rows[0]["source"] == "claude-code"


def test_list_sessions_rejects_non_positive_limit(tmp_path):
    claude = tmp_path / "claude"
    claude.mkdir()
    (claude / "a.jsonl").write_text("{}\n")
    for bad in (0, -1):
        try:
            list_sessions(str(claude), source="claude-code", limit=bad)
        except ValueError as exc:
            assert "limit" in str(exc)
        else:
            raise AssertionError(f"expected ValueError for limit={bad}")


def test_list_sessions_newest_first_then_path(tmp_path):
    claude = tmp_path / "claude"
    claude.mkdir()
    first = claude / "b.jsonl"
    second = claude / "a.jsonl"
    first.write_text("{}\n")
    second.write_text("{}\n")
    os.utime(first, (200, 200))
    os.utime(second, (200, 200))  # same mtime: tie-break by path
    rows = list_sessions(str(claude), source="claude-code")
    assert [r["transcript"].rsplit("/", 1)[-1] for r in rows] == ["a.jsonl", "b.jsonl"]


def test_hidden_path_match_cannot_displace_visible_result(tmp_path, capsys):
    hidden = tmp_path / ("ghp_" + "HiddenMatch" + "a" * 25 + ".jsonl")
    visible = tmp_path / "hiddenmatch.jsonl"
    for timestamp, path in enumerate((visible, hidden), start=1):
        path.touch()
        os.utime(path, (timestamp, timestamp))

    for query, expected in (("HiddenMatch", ["hiddenmatch.jsonl"]),
                            ("github_token", ["[REDACTED:github_token].jsonl"]),
                            ("HiddenMatchaaa", [])):
        assert main(["sessions", "--json", "--claude-dir", str(tmp_path),
                     "--search", query, "--limit", "1"]) == 0
        rows = json.loads(capsys.readouterr().out)["sessions"]
        result = call_tool("list_sessions", dict(claude_dir=str(tmp_path), search=query, limit=1))
        assert json.loads(result["content"][0]["text"])["sessions"] == rows
        assert [Path(row["transcript"]).name for row in rows] == expected


def test_tied_cross_source_aliases_rank_before_dedup_and_limit(tmp_path, capsys):
    claude = tmp_path / "z-claude"
    codex = tmp_path / "a-codex"
    claude.mkdir()
    codex.mkdir()
    original = claude / "original.jsonl"
    original.write_text("{}\n")
    os.link(original, codex / "alias.jsonl")
    database = tmp_path / "m-opencode.db"
    _make_opencode_db(database)
    for path in (original, database):
        os.utime(path, (100, 100))

    for limit in (1, 2, 3):
        args = dict(source="all", claude_dir=str(claude), codex_dir=str(codex),
                    opencode_db=str(database), limit=limit)
        assert main(["sessions", "--json", "--source", "all", "--claude-dir", str(claude),
                     "--codex-dir", str(codex), "--opencode-db", str(database),
                     "--limit", str(limit)]) == 0
        rows = json.loads(capsys.readouterr().out)["sessions"]
        result = call_tool("list_sessions", args)
        assert json.loads(result["content"][0]["text"])["sessions"] == rows
        assert [row["source"] for row in rows] == ["codex", "opencode"][:limit]
