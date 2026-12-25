"""Stable memory-regression checks for large sessions.

These tests assert *bounds* with wide margins rather than exact numbers, so
they stay meaningful across Python versions and machines while still catching
a return to retaining whole payloads or materializing the replay page.
"""

from __future__ import annotations

import io
import tempfile
import tracemalloc

from agent_soc.engine import analyze, load_sessions
from agent_soc.models import Session, ToolCall
from agent_soc.policy import Policy
from agent_soc import replay, rules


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


def test_scan_memory_does_not_grow_with_the_number_of_outputs(make_transcript):
    output = "plain output\n" * 40_000  # about 0.5 MB
    call = {"tool": "Bash", "input": {"command": "chmod 777 x"}, "result": output}
    paths = [make_transcript([call], name=f"s{i}.jsonl") for i in range(24)]
    kept_peak, kept = _peak(lambda: analyze(paths))
    peak, dropped = _peak(lambda: analyze(paths, keep_outputs=False))
    assert kept_peak > 24 * len(output)
    # One transcript line, its decoded record and its output are alive at once.
    assert peak < 8 * len(output)
    assert [f.to_dict() for f in dropped[1]] == [f.to_dict() for f in kept[1]]
    assert len(dropped[1]) == 24
    assert [len(s.tool_calls) for s in dropped[0]] == [1] * 24
    assert {c.result_text for s in kept[0] for c in s.tool_calls} == {output}
    assert {c.result_text for s in dropped[0] for c in s.tool_calls} == {""}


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


# ---------------------------------------------------------------------------
# Rule evaluation work bounds
# ---------------------------------------------------------------------------

REPEATED_COMMAND = "git status --short && ls -la src | head -20"


def _bash_session(n: int, command: str = REPEATED_COMMAND) -> Session:
    session = Session("bench", "bench.jsonl", session_id="bench", cwd="/repo")
    for i in range(n):
        session.tool_calls.append(
            ToolCall(
                "bench", session.path, i, i, "Bash", {"command": command}, cwd="/repo"
            )
        )
    return session


def _finding_keys(findings) -> list[tuple]:
    return [
        (f.rule, str(f.severity), f.evidence.matched, f.evidence.excerpt)
        for f in findings
    ]


def test_repeated_commands_are_analyzed_once():
    rules._tokens.cache_clear()
    rules._split_shell.cache_clear()
    rules.run_rules([_bash_session(200)], Policy())
    # The single command has three segments; each is split and tokenized once
    # no matter how many calls repeat it.
    assert rules._split_shell.cache_info().misses == 1
    assert rules._tokens.cache_info().misses <= 4


def test_memoization_does_not_change_findings():
    one = _finding_keys(rules.run_rules([_bash_session(1)], Policy()))
    many = _finding_keys(rules.run_rules([_bash_session(200)], Policy()))
    assert many == one


def test_oversized_commands_are_not_retained():
    rules._tokens.cache_clear()
    rules._split_shell.cache_clear()
    oversized = "echo " + "x" * rules._CACHE_TEXT_LIMIT
    rules.run_rules([_bash_session(1, oversized)], Policy())
    # An untrusted, oversized command must never become a cache entry.
    assert rules._split_shell.cache_info().currsize == 0
    assert rules._tokens.cache_info().currsize == 0


def test_simple_segments_skip_shlex(monkeypatch):
    calls = []
    real = rules.shlex

    class CountingShlex:
        def split(self, *args, **kwargs):
            calls.append(args)
            return real.split(*args, **kwargs)

        def __getattr__(self, name):
            return getattr(real, name)

    rules._tokens.cache_clear()
    monkeypatch.setattr(rules, "shlex", CountingShlex())
    # Text without quotes or escapes is split by the C-level regex fast path.
    assert rules._tokens("git status --short") == ("git", "status", "--short")
    assert calls == []
