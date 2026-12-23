"""Synthetic transcripts only. Each parameter is one independent session."""

import json
import sqlite3
from contextlib import closing

import pytest

from agent_soc.engine import analyze


def transcript(tmp_path, provider, command):
    args = {"command": command}
    if provider == "opencode":
        path = tmp_path / "opencode.db"
        part = {"type": "tool", "tool": "bash", "callID": "c", "state": {"input": args}}
        with closing(sqlite3.connect(path)) as db:
            db.executescript("""
                CREATE TABLE session(id, directory);
                INSERT INTO session VALUES ('s', '/repo');
                CREATE TABLE part(session_id, time_created, data);
            """)
            db.execute("INSERT INTO part VALUES ('s', 1, ?)", (json.dumps(part),))
            db.commit()
        return path
    path = tmp_path / "session.jsonl"
    if provider == "codex":
        rows = [
            {"type": "session_meta", "payload": {"id": "s", "cwd": "/repo"}},
            {"type": "response_item", "payload": {"type": "function_call", "call_id": "c",
             "name": "exec_command", "arguments": json.dumps({"cmd": command})}},
        ]
    else:
        block = {"type": "tool_use", "name": "Bash", "id": "c", "input": args}
        rows = [{"type": "assistant", "sessionId": "s", "cwd": "/repo",
                 "message": {"role": "assistant", "content": [block]}}]
    path.write_text("\n".join(map(json.dumps, rows)))
    return path


@pytest.mark.parametrize("provider", ["claude", "codex", "opencode"])
@pytest.mark.parametrize("risky,mode", [
    (True, "777"), (True, "o+w"), (True, "go+w"), (True, "o=rw"),
    (False, "755"), (False, "ug+w"), (False, "o-w"), (False, "a+w,o-w"),
    # Second round: chained actions and special bits.
    (True, "o+r+w"), (True, "a=rw-X"), (True, "1777"), (True, "u+x,og+w"),
    (False, "a+w,o+r-w"), (False, "o+w-w"), (False, "2755"), (False, "g=rw"),
])
def test_permissions(tmp_path, provider, risky, mode):
    command = f"chmod {mode} artifact"
    sessions, findings, warnings = analyze([transcript(tmp_path, provider, command)])
    assert not warnings
    assert sessions[0].tool_calls[0].tool_input["command"] == command
    assert [f.rule for f in findings] == (["PERMISSION_WIDENING"] if risky else [])
