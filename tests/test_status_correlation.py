"""Inert provider records; no commands are executed."""

import json
import re
import sqlite3
from contextlib import closing

import pytest

from agent_soc.engine import analyze
from agent_soc.cli import main


def records(provider, events):
    for key, value in events:
        if key == "session":
            sid = value
            if provider == "codex":
                yield {"type": "session_meta", "payload": {"id": sid}}
            continue
        if provider == "codex":
            if value == "call":
                payload = dict(type="function_call", call_id=key, name="exec_command",
                               arguments=json.dumps({"cmd": "chmod 777 artifact"}))
            elif value == "exit":
                yield {"type": "event_msg", "payload": dict(
                    type="exec_command_end", call_id=key, exit_code=1)}
                continue
            else:
                payload = dict(type="function_call_output", call_id=key, status=value)
            yield {"type": "response_item", "payload": payload}
        else:
            role = "assistant" if value == "call" else "user"
            if value == "call":
                block = dict(type="tool_use", name="Bash", id=key,
                             input={"command": "chmod 777 artifact"})
            else:
                block = dict(type="tool_result", tool_use_id=key, status=value)
            yield dict(type=role, sessionId=sid, message=dict(role=role, content=[block]))


@pytest.mark.parametrize("provider", ["claude", "codex"])
@pytest.mark.parametrize("events,expected", [
    ([("a", "call"), ("b", "call"), ("b", "completed"), ("a", "failed")],
     ["failed", "completed"]),
    ([("a", "call"), ("a", "denied"), ("retry", "call"), ("retry", "completed")],
     ["denied", "completed"]),
    ([("a", "call"), ("a", "call"), ("a", "completed")], ["unknown", "unknown"]),
    ([("a", "call"), ("a", "failed"), ("a", "call"), ("a", "completed")],
     ["unknown", "unknown"]),
    ([(None, "call"), (None, "completed"), (" ", "call"), (" ", "failed")],
     ["unknown", "unknown"]),
    ([("a", "call"), ("a", "completed"), ("a", "failed"), ("a", "completed")],
     ["unknown"]),
    ([("a", "call"), ("a", "pending"), ("a", "completed")], ["completed"]),
    ([("a", "call"), ("session", "other"), ("a", "completed")], ["unknown"]),
    ([("a", "call"), ("session", "other"), ("a", "call"), ("a", "failed")],
     ["unknown", "failed"]),
])
def test_jsonl_join(tmp_path, provider, events, expected):
    path = tmp_path / "session.jsonl"
    rows = records(provider, [("session", "first"), *events])
    path.write_text("\n".join(map(json.dumps, rows)))
    _, findings, warnings = analyze([path])
    assert not warnings
    assert [f.to_dict()["evidence"]["tool_status"] for f in findings] == expected
    output = tmp_path / "replay.html"
    assert main(["replay", str(path), "-o", str(output)]) == 0
    page = output.read_text()
    assert re.findall('data-status="(\\w+)"', page) == expected
    assert "777 artifact" not in page


@pytest.mark.parametrize("order", [("completed", "exit"), ("exit", "completed")])
def test_codex_conflicting_channels(tmp_path, order):
    test_jsonl_join(tmp_path, "codex", [("a", "call"), *[("a", v) for v in order]],
                    ["unknown"])


@pytest.mark.parametrize("provider", ["claude", "codex"])
def test_duplicate_id_keeps_output_alert(tmp_path, provider):
    path = tmp_path / "session.jsonl"
    rows = list(records(provider, [
        ("session", "s"), ("x", "call"), ("x", "call"), ("x", "completed")
    ]))
    marker = "password=SyntheticMarker12345"
    if provider == "claude":
        rows[-1]["message"]["content"][0]["content"] = marker
    else:
        rows[-1]["payload"]["output"] = marker
    path.write_text("\n".join(map(json.dumps, rows)))
    _, findings, _ = analyze([path])
    assert sorted(f.rule for f in findings) == [
        "PERMISSION_WIDENING", "PERMISSION_WIDENING", "SECRET_IN_TOOL_OUTPUT"
    ]
    assert all(f.to_dict()["evidence"]["tool_status"] == "unknown" for f in findings)
    assert marker not in str(findings)


def test_opencode_status_is_inline(tmp_path):
    path = tmp_path / "opencode.db"
    with closing(sqlite3.connect(path)) as db:
        db.executescript("""
            CREATE TABLE session(id, directory);
            INSERT INTO session VALUES ('a', '/repo'), ('b', '/other');
            CREATE TABLE part(session_id, time_created, data);
        """)
        for sid, key, status, code in [
            ("a", "x", "error", 1), ("b", "x", "completed", 0),
            ("a", "x", "pending", None), ("b", None, "denied", None),
            ("a", "retry", "completed", 2), ("b", "retry", "failed", 0),
            ("b", "missingCanary", None, None),
        ]:
            state = dict(input={"command": "chmod 777 artifact"}, status=status,
                         metadata={"exit": code})
            if status is None:
                del state["status"], state["metadata"]
                state["output"] = "privateOutputCanary"
            part = dict(type="tool", tool="bash", callID=key, state=state)
            db.execute("INSERT INTO part VALUES (?, 1, ?)", (sid, json.dumps(part)))
        db.commit()
    _, findings, warnings = analyze([path])
    assert not warnings
    assert [f.to_dict()["evidence"]["tool_status"] for f in findings] == [
        "failed", "completed", "pending", "denied", "unknown", "unknown", "unknown"
    ]
    output = tmp_path / "replay.html"
    assert main(["replay", str(path), "-o", str(output)]) == 0
    page = output.read_text()
    statuses = re.findall(r'data-status="(\w+)"', page)
    assert statuses == ["failed", "pending", "unknown", "completed", "denied", "unknown", "unknown"]
    shortcuts = re.findall(r'data-event="(\d+)"[^>]*>[^<]+ · (\w+)</button>', page)
    assert shortcuts == [(str(i), status) for i, status in enumerate(statuses)]
    assert "Canary" not in page and "777 artifact" not in page


@pytest.mark.parametrize("provider", ["claude", "codex"])
@pytest.mark.parametrize("resume,expected", [
    ([("x", "failed")], ["failed", "completed"]),
    ([("x", "completed"), ("x", "call"), ("x", "failed")],
     ["unknown", "completed", "unknown"]),
])
def test_resumed_session(tmp_path, provider, resume, expected):
    test_jsonl_join(tmp_path, provider, [
        ("x", "call"), ("x", "pending"), ("session", "other"),
        ("x", "call"), ("x", "completed"), ("session", "first"), *resume,
    ], expected)


@pytest.mark.parametrize("sid", [None, "", " "])
def test_codex_anonymous_segments_are_isolated(tmp_path, sid):
    test_jsonl_join(tmp_path, "codex", [
        ("session", sid), ("x", "call"), ("session", sid), ("x", "completed"),
    ], ["unknown"])


def test_codex_late_exit_across_compressed_frames(tmp_path):
    import zstandard
    from agent_soc.parsers.agents import codex

    path = tmp_path / "session.jsonl.zst"
    compressor = zstandard.ZstdCompressor()
    with path.open("wb") as stream:
        for events in [
            [("session", "a"), ("x", "call"), ("x", "pending")],
            [("session", "b"), ("x", "call"), ("x", "completed")],
            [("session", "a"), ("x", "exit")],
        ]:
            data = "".join(json.dumps(row) + "\n" for row in records("codex", events))
            stream.write(compressor.compress(data.encode()))
    assert [(c.session_id, c.outcome) for c in codex(path).tool_calls] == [
        ("a", "failed"), ("b", "completed"),
    ]


@pytest.mark.parametrize("provider", ["claude", "codex"])
def test_interleaved_call_directories(tmp_path, provider):
    from agent_soc.parsers import ClaudeCodeParser
    from agent_soc.parsers.agents import codex

    rows = []
    for n, (sid, cwd) in enumerate([
        ("a", "/alpha"), ("b", None), ("b", "/beta"), ("a", None), ("b", None),
    ]):
        segment = list(records(provider, [("session", sid), (str(n), "call")]))
        if cwd:
            metadata = segment[0]["payload"] if provider == "codex" else segment[0]
            metadata["cwd"] = cwd
        rows.extend(segment)
    path = tmp_path / "sessions.jsonl"
    path.write_text("\n".join(map(json.dumps, rows)))
    session = codex(path) if provider == "codex" else ClaudeCodeParser().parse(path)
    assert [c.cwd for c in session.tool_calls] == ["/alpha", None, "/beta", "/alpha", "/beta"]
