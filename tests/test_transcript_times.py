import json
import os

from agent_soc.catalog import list_sessions
from agent_soc.parsers import ClaudeCodeParser
from agent_soc.parsers.agents import codex
from agent_soc.replay import render


def test_codex_preserves_source_times_in_transcript_order(tmp_path):
    path = tmp_path / "rollout.jsonl"
    start = "2026-01-02T01:00:00.123456-05:00"
    end = "2026-01-02T02:00:00.001+09:00"
    header = {"type": "session_meta", "payload": {"id": "example"}}
    patch = {"type": "custom_tool_call", "name": "apply_patch",
             "input": "*** Add File: a\n*** Update File: b"}
    rows = [
        dict(header, timestamp=start),
        {"type": "response_item", "timestamp": start, "payload": patch},
        header,
    ]
    for time in (42, "invalid-time", end):
        rows.append({"type": "response_item", "timestamp": time,
                     "payload": {"type": "function_call", "name": "exec_command"}})
    path.write_text("".join(json.dumps(row) + "\n" for row in rows))
    session = codex(path)
    assert (session.started_at, session.ended_at) == (start, end)
    assert [call.timestamp for call in session.tool_calls] == [
        start, start, None, "invalid-time", end
    ]
    html = render([session])
    assert all(value not in html for value in (start, end, "invalid-time"))
    assert html.index("S1 / L2") < html.index("S1 / L4") < html.index("S1 / L5") < html.index("S1 / L6")


def test_sessions_use_fractional_file_mtime_with_whole_second_utc_display(tmp_path):
    for name, fraction in [("a", 100_000_000), ("z", 900_000_000)]:
        path = tmp_path / f"{name}.jsonl"
        path.write_text('{"timestamp":"invalid-time"}\n')
        ns = 1_700_000_000_000_000_000 + fraction
        os.utime(path, ns=(ns, ns))
    rows = list_sessions(tmp_path)
    assert rows[0]["transcript"].endswith("z.jsonl")
    assert rows[0]["modified_at"] == rows[1]["modified_at"] == "2023-11-14T22:13:20Z"


def test_claude_replay_preserves_order_with_missing_and_invalid_times(tmp_path):
    path = tmp_path / "claude.jsonl"
    times = ["2026-01-02T01:00:00.999-05:00", None, "bad-time", "2026-01-02T02:00:00Z"]
    with path.open("w") as stream:
        for index, time in enumerate(times):
            tool = {"type": "tool_use", "id": str(index), "name": "Read", "input": {}}
            row = {"type": "assistant", "message": {"content": [tool]}}
            if time is not None:
                row["timestamp"] = time
            print(json.dumps(row), file=stream)
    session = ClaudeCodeParser().parse(path)
    assert (session.started_at, session.ended_at) == (times[0], times[-1])
    assert [call.timestamp for call in session.tool_calls] == times
    html = render([session])
    assert "bad-time" not in html
    positions = [html.index(f"S1 / L{line}") for line in range(1, 5)]
    assert positions == sorted(positions)

import sqlite3
from contextlib import closing

from agent_soc.engine import load_sessions
from agent_soc.report import build_report


def _opencode_db(path, sessions, parts):
    with closing(sqlite3.connect(path)) as db:
        db.execute("CREATE TABLE session(id TEXT, directory TEXT)")
        db.executemany("INSERT INTO session VALUES (?, ?)", sessions)
        db.execute("CREATE TABLE part(session_id TEXT, data TEXT, time_created)")
        for row in parts:
            db.execute("INSERT INTO part VALUES (?, ?, ?)", row)
        db.commit()


def test_opencode_sessions_order_is_deterministic_and_timestamps_parse_mixed_formats(tmp_path, monkeypatch):
    monkeypatch.setenv("TZ", "US/Pacific")
    monkeypatch.setenv("LC_ALL", "en_US.UTF-8")
    path = tmp_path / "mixed.db"
    _opencode_db(
        path,
        [("z-session", "/z"), ("a-session", "/a"), ("m-session", "/m")],
        [
            ("z-session", json.dumps({"type": "tool", "tool": "bash", "callID": "z1",
                                      "state": {"input": {"command": "echo z"}, "output": "ok", "status": "completed"}}),
             "2026-01-02 00:00:00"),  # naive
            ("a-session", json.dumps({"type": "tool", "tool": "bash", "callID": "a1",
                                      "state": {"input": {"command": "echo a"}, "output": "ok", "status": "completed"}}),
             "2026-01-01T23:00:00-05:00"),  # offset, same instant as 2026-01-02T04:00:00Z
            ("m-session", json.dumps({"type": "tool", "tool": "bash", "callID": "m1",
                                      "state": {"input": {"command": "echo m"}, "output": "ok", "status": "completed"}}),
             "2026-01-01T12:30:00Z"),
        ],
    )
    sessions, warnings = load_sessions([path])
    assert warnings == []
    assert [s.session_id for s in sessions] == ["m-session", "z-session", "a-session"]
    assert sessions[0].started_at == "2026-01-01T12:30:00Z"
    assert sessions[1].started_at == "2026-01-02T00:00:00Z"
    assert sessions[2].started_at == "2026-01-02T04:00:00Z"

    report = build_report(sessions, [])
    assert [s["session_id"] for s in report["sessions"]] == ["m-session", "z-session", "a-session"]


def test_session_listing_and_report_are_deterministic_under_varied_tz_locale(tmp_path, monkeypatch):
    monkeypatch.setenv("TZ", "Asia/Tokyo")
    monkeypatch.setenv("LC_ALL", "C")
    for name, ns in [("b.jsonl", 1_700_000_000_100_000_000), ("a.jsonl", 1_700_000_000_100_000_000)]:
        p = tmp_path / name
        p.write_text('{"type":"session_meta","payload":{"id":"s"}}\n')
        os.utime(p, ns=(ns, ns))
    rows = list_sessions(tmp_path)
    assert [r["transcript"].rsplit("/", 1)[-1] for r in rows] == ["a.jsonl", "b.jsonl"]
    assert all(r["modified_at"] == "2023-11-14T22:13:20Z" for r in rows)

    monkeypatch.setenv("TZ", "US/Eastern")
    monkeypatch.setenv("LC_ALL", "de_DE.UTF-8")
    rows2 = list_sessions(tmp_path)
    assert rows2 == rows


def test_parse_timestamp_accepts_arbitrary_fractional_digits():
    from datetime import timezone
    from agent_soc.parsers.base import parse_timestamp, timestamp_sort_key

    dt1 = parse_timestamp("2023-11-14T22:13:20.5Z")
    dt2 = parse_timestamp("2023-11-14T22:13:20.50Z")
    dt3 = parse_timestamp("2023-11-14T22:13:21Z")
    assert dt1 is not None and dt1 == dt2
    assert dt1.tzinfo == timezone.utc
    assert timestamp_sort_key("2023-11-14T22:13:20.5Z") < timestamp_sort_key("2023-11-14T22:13:21Z")
    assert dt3 is not None and dt1 < dt3


def test_opencode_tool_order_uses_instants_across_midnight(tmp_path):
    tool = json.dumps({"type": "tool", "tool": "bash", "state": {"status": "completed"}})
    for table in ("part", "session_part"):
        path = tmp_path / f"{table}.db"
        _opencode_db(path, [("s", "/s")], [
            ("s", tool, "2025-12-31T23:30:00-05:00"),
            ("s", tool, "2026-01-01T01:00:00+09:00"),
            ("s", tool, "2025-12-31T16:00:00Z"),
        ])
        if table == "session_part":
            with closing(sqlite3.connect(path)) as db:
                db.execute("ALTER TABLE part RENAME TO session_part")
        sessions, warnings = load_sessions([path])
        assert warnings == []
        session, = sessions
        assert session.started_at == "2025-12-31T16:00:00Z"
        assert session.ended_at == "2026-01-01T04:30:00Z"
        assert [call.line for call in session.tool_calls] == [2, 3, 1]
