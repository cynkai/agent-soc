"""Stable memory-regression checks for large sessions.

These tests assert *bounds* with wide margins rather than exact numbers, so
they stay meaningful across Python versions and machines while still catching
a return to retaining whole payloads or materializing the replay page.
"""

from __future__ import annotations

import io
import tempfile
import tracemalloc

from agent_soc.engine import load_sessions
from agent_soc.models import Session, ToolCall
from agent_soc import replay


def _calls(n: int) -> list[dict]:
    shapes = [
        {"tool": "Bash", "input": {"command": "git status --short  # filler"},
         "result": "output text " * 20},
        {"tool": "Read", "input": {"file_path": "/repo/src/module.py"},
         "result": "line: content\n" * 10},
        {"tool": "Write", "input": {"file_path": "/repo/out/file.py", "content": "x = 1\n" * 5},
         "result": "ok"},
    ]
    return [shapes[i % len(shapes)] for i in range(n)]


def _peak(fn) -> tuple[int, object]:
    tracemalloc.start()
    try:
        value = fn()
        return tracemalloc.get_traced_memory()[1], value
    finally:
        tracemalloc.stop()


def test_parser_retention_per_call(make_transcript):
    path = make_transcript(_calls(2000))
    peak, sessions = _peak(lambda: load_sessions([path])[0])
    assert len(sessions[0].tool_calls) == 2000
    # Measured ~1.1 kB per call; 2 kB leaves room for interpreter differences
    # while still failing if calls retain payload copies or duplicated strings.
    assert peak < 2000 * 2000


def test_parser_retention_scales_linearly(make_transcript):
    small = make_transcript(_calls(1000))
    large = make_transcript(_calls(4000))
    small_peak, _ = _peak(lambda: load_sessions([small]))
    large_peak, _ = _peak(lambda: load_sessions([large]))
    assert large_peak < small_peak * 4.5


def test_replay_writes_page_in_bounded_chunks(monkeypatch, tmp_path):
    monkeypatch.setattr(replay, "SPOOL_LIMIT", 64 * 1024)
    monkeypatch.setattr(replay, "run_rules", lambda sessions, policy: [])
    session = Session("test", "synthetic.jsonl", session_id="s", cwd="/repo")
    for i in range(8000):
        session.tool_calls.append(
            ToolCall("test", session.path, i, i, "Read", {"file_path": "/repo/file.py"})
        )

    def render():
        with tempfile.SpooledTemporaryFile(
            max_size=64 * 1024, mode="w+", encoding="utf-8", newline="", dir=tmp_path
        ) as out:
            replay.render_into(out, [session], warnings=[])
            return out.tell()

    peak, size = _peak(render)
    assert size > 10 * 64 * 1024
    # The page is far larger than the spool limit; measured peak is about half
    # the page size and barely grows with it, while materializing the page
    # would hold the rows plus the joined string (more than the page itself).
    assert peak < size


def test_streamed_render_matches_string_render():
    sessions = [replay.demo()]
    expected = replay.render(sessions, synthetic=True)
    streamed = io.StringIO()
    replay.render_into(streamed, sessions, synthetic=True, warnings=[])
    assert streamed.getvalue() == expected
