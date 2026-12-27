import json
import os
import time
from pathlib import Path

import pytest

from agent_soc.catalog import parse_until
from agent_soc.cli import EXIT_ERROR, main


def _write_claude_session(
    path: Path, mtime: int, prompt: str = "hello", command: str | None = None
) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    rows = [
        {
            "type": "user",
            "timestamp": "2026-01-01T00:00:00Z",
            "message": {"content": prompt},
        },
    ]
    if command is not None:
        rows.append(
            {
                "type": "assistant",
                "timestamp": "2026-01-01T00:00:01Z",
                "message": {
                    "content": [
                        {
                            "type": "tool_use",
                            "id": "t1",
                            "name": "Bash",
                            "input": {"command": command},
                        }
                    ]
                },
            }
        )
        rows.append(
            {
                "type": "user",
                "timestamp": "2026-01-01T00:00:02Z",
                "message": {
                    "content": [
                        {"type": "tool_result", "tool_use_id": "t1", "content": "ok"}
                    ]
                },
            }
        )
    path.write_text("".join(json.dumps(r) + "\n" for r in rows), encoding="utf-8")
    os.utime(path, (mtime, mtime))
    return path


def _write_codex_session(path: Path, mtime: int, command: str = "echo hi") -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    rows = [
        {"type": "session_meta", "payload": {"id": path.stem, "cwd": "/tmp/demo"}},
        {
            "type": "response_item",
            "payload": {
                "type": "function_call",
                "name": "shell_command",
                "arguments": json.dumps({"command": command}),
                "call_id": "c1",
            },
        },
    ]
    path.write_text("".join(json.dumps(r) + "\n" for r in rows), encoding="utf-8")
    os.utime(path, (mtime, mtime))
    return path


def test_parse_until_accepts_duration_and_date():
    now = 2_000_000_000.0
    from datetime import datetime, timezone

    fixed = datetime.fromtimestamp(now, tz=timezone.utc)
    assert parse_until("24h", now=fixed) == int((now - 86400) * 1_000_000_000)
    # date is inclusive end-of-day local
    ns = parse_until("2026-12-20")
    # end of day should be >= start of day
    from agent_soc.catalog import parse_since

    assert ns >= parse_since("2026-12-20")


@pytest.mark.parametrize(
    "value",
    [
        "0h",
        "0d",
        "-1d",
        "1.5h",
        "abc",
        "2026-2-20",
        "2026-02-30",
        "999999999999999999d",
        "24",
        "h",
        "",
    ],
)
def test_parse_until_rejects_invalid(value):
    with pytest.raises(ValueError):
        parse_until(value)


def test_sessions_until_filters_and_is_inclusive(tmp_path: Path, capsys):
    claude = tmp_path / "claude"
    now = time.time()
    _write_claude_session(claude / "old.jsonl", int(now - 3 * 86400), "old")
    _write_claude_session(claude / "mid.jsonl", int(now - 2 * 86400), "mid")
    _write_claude_session(claude / "new.jsonl", int(now - 60), "new")

    rc = main(
        [
            "sessions",
            "--source",
            "claude-code",
            "--claude-dir",
            str(claude),
            "--until",
            "24h",
            "--json",
        ]
    )
    out = capsys.readouterr()
    assert rc == 0
    names = [Path(r["transcript"]).name for r in json.loads(out.out)["sessions"]]
    assert "new.jsonl" not in names
    assert "old.jsonl" in names
    assert "mid.jsonl" in names

    # date form: end-of-day inclusive
    day_dir = tmp_path / "claude-day"
    local_start = int(time.mktime((2026, 12, 20, 0, 0, 0, -1, -1, -1)))
    local_end = int(time.mktime((2026, 12, 20, 23, 59, 30, -1, -1, -1)))
    _write_claude_session(day_dir / "in.jsonl", local_end, "in")
    _write_claude_session(day_dir / "out.jsonl", local_start + 86400 + 10, "out")
    rc = main(
        [
            "sessions",
            "--source",
            "claude-code",
            "--claude-dir",
            str(day_dir),
            "--until",
            "2026-12-20",
            "--json",
        ]
    )
    out = capsys.readouterr()
    assert rc == 0
    names = [Path(r["transcript"]).name for r in json.loads(out.out)["sessions"]]
    assert names == ["in.jsonl"]


def test_sessions_since_and_until_window(tmp_path: Path, capsys):
    claude = tmp_path / "claude"
    now = time.time()
    _write_claude_session(claude / "old.jsonl", now - 5 * 86400, "old")
    _write_claude_session(claude / "mid.jsonl", now - 2 * 86400, "mid")
    _write_claude_session(claude / "new.jsonl", now - 60, "new")

    rc = main(
        [
            "sessions",
            "--source",
            "claude-code",
            "--claude-dir",
            str(claude),
            "--since",
            "3d",
            "--until",
            "24h",
            "--json",
        ]
    )
    out = capsys.readouterr()
    assert rc == 0
    names = [Path(r["transcript"]).name for r in json.loads(out.out)["sessions"]]
    assert names == ["mid.jsonl"]


def test_scan_until_filters(tmp_path: Path, capsys):
    codex = tmp_path / "codex"
    now = time.time()
    _write_codex_session(codex / "old.jsonl", now - 3 * 86400, "echo old")
    _write_codex_session(codex / "new.jsonl", now - 60, "echo new")

    rc = main(
        [
            "scan",
            "--until",
            "24h",
            "--source",
            "codex",
            "--codex-dir",
            str(codex),
            "--format",
            "json",
        ]
    )
    out = capsys.readouterr()
    assert rc == 0
    data = json.loads(out.out)
    transcripts = [Path(s["transcript"]).name for s in data["sessions"]]
    assert transcripts == ["old.jsonl"]


def test_scan_until_with_paths_is_usage_error(tmp_path: Path, capsys):
    p = tmp_path / "a.jsonl"
    p.write_text("{}\n")
    rc = main(["scan", str(p), "--until", "7d"])
    assert rc == EXIT_ERROR
    err = capsys.readouterr().err
    assert "--until" in err
    assert "explicit" in err.lower() or "path" in err.lower()


def test_scan_until_invalid_value(tmp_path: Path, capsys):
    codex = tmp_path / "codex"
    codex.mkdir()
    rc = main(
        ["scan", "--until", "nope", "--source", "codex", "--codex-dir", str(codex)]
    )
    assert rc == EXIT_ERROR
    err = capsys.readouterr().err
    assert "--until" in err
    assert "invalid" in err.lower()


def test_sessions_until_invalid_value(tmp_path: Path, capsys):
    claude = tmp_path / "claude"
    claude.mkdir()
    rc = main(["sessions", "--claude-dir", str(claude), "--until", "0h"])
    assert rc == EXIT_ERROR
    err = capsys.readouterr().err
    assert "--until" in err


def test_replay_until_requires_latest(tmp_path: Path, capsys):
    source = _write_claude_session(tmp_path / "session.jsonl", 1_700_000_000)
    out = tmp_path / "out.html"
    rc = main(["replay", str(source), "--until", "7d", "-o", str(out)])
    assert rc == EXIT_ERROR
    err = capsys.readouterr().err
    assert "--until" in err and "--latest" in err


def test_replay_latest_until_filters(tmp_path: Path, capsys):
    claude = tmp_path / "claude"
    now = time.time()
    _write_claude_session(
        claude / "old.jsonl", int(now - 3 * 86400), "old", command="echo old"
    )
    _write_claude_session(
        claude / "new.jsonl", int(now - 60), "new", command="echo new"
    )
    out = tmp_path / "out.html"
    rc = main(
        [
            "replay",
            "--latest",
            "--until",
            "24h",
            "--claude-dir",
            str(claude),
            "-o",
            str(out),
        ]
    )
    assert rc == 0
    page = out.read_text(encoding="utf-8")
    assert "echo new" not in page
    assert "Command" in page


def test_stats_until_filters(tmp_path: Path, capsys):
    claude = tmp_path / "claude"
    now = time.time()
    _write_claude_session(claude / "old.jsonl", now - 3 * 86400, "old")
    _write_claude_session(claude / "new.jsonl", now - 60, "new")
    rc = main(
        [
            "stats",
            "--claude-dir",
            str(claude),
            "--source",
            "claude-code",
            "--since",
            "7d",
            "--until",
            "24h",
            "--json",
            "--no-config",
        ]
    )
    out = capsys.readouterr()
    assert rc == 0
    data = json.loads(out.out)
    assert data["sessions_scanned"] == 1
    assert data["until"] == "24h"
