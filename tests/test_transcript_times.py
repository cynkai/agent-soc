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
