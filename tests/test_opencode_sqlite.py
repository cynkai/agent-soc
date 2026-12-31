import json
import sqlite3
from contextlib import closing

import pytest

from agent_soc.engine import ScanDiagnostics, load_sessions


def insert_tool(db, sid, command, *, call_id="shared", output="ok", status="completed",
                exit_code=None, time_created=None):
    state = {"input": {"command": command}, "output": output, "status": status}
    if exit_code is not None:
        state["metadata"] = {"exit": exit_code}
    data = {"type": "tool", "tool": "bash", "callID": call_id, "state": state}
    if time_created is None:
        db.execute("INSERT INTO part(session_id, data) VALUES (?, ?)", (sid, json.dumps(data)))
    else:
        db.execute("INSERT INTO part(session_id, data, time_created) VALUES (?, ?, ?)",
                   (sid, json.dumps(data), time_created))


@pytest.mark.parametrize("missing", ["directory", "time_created"])
def test_optional_column_preserves_calls_and_marks_partial(tmp_path, missing):
    path = tmp_path / "backup #1.sqlite"
    with closing(sqlite3.connect(path)) as db:
        db.execute("CREATE TABLE session(id)" if missing == "directory"
                   else "CREATE TABLE session(id, directory)")
        db.execute("INSERT INTO session(id) VALUES ('s')")
        db.execute("CREATE TABLE part(session_id, data)" if missing == "time_created"
                   else "CREATE TABLE part(session_id, data, time_created)")
        insert_tool(db, "s", "first")
        insert_tool(db, "s", "second")
        db.commit()
    before = path.read_bytes()
    diagnostics = ScanDiagnostics()
    sessions, warnings = load_sessions([path], diagnostics=diagnostics)
    assert len(sessions) == 1, warnings
    assert [call.tool_input["command"] for call in sessions[0].tool_calls] == ["first", "second"]
    assert diagnostics.partial_records and not diagnostics.skipped_files
    assert any(missing in warning for warning in warnings)
    assert list(tmp_path.iterdir()) == [path]
    assert path.read_bytes() == before


def test_live_wal_isolates_sessions_and_ignores_uncommitted_parts(tmp_path):
    path = tmp_path / "opencode.db"
    wal = tmp_path / "opencode.db-wal"
    with closing(sqlite3.connect(path)) as db:
        db.executescript("""
            PRAGMA journal_mode=WAL;
            CREATE TABLE session(id, directory);
            INSERT INTO session VALUES ('a', '/a'), ('b', '/b'), (NULL, '/unknown');
            CREATE TABLE part(session_id, data, time_created);
        """)
        insert_tool(db, "b", "second")
        insert_tool(db, "a", "first")
        insert_tool(db, None, "unassigned")
        db.commit()
        insert_tool(db, "a", "pending")
        before = path.read_bytes(), wal.read_bytes()
        sessions, warnings = load_sessions([path])
        assert (path.read_bytes(), wal.read_bytes()) == before
    assert {s.session_id: [(c.session_id, c.cwd, c.tool_input["command"]) for c in s.tool_calls]
            for s in sessions} == {"a": [("a", "/a", "first")], "b": [("b", "/b", "second")]}
    assert sum("WAL/journal" in w for w in warnings) == 1
    assert any("unmatched" in w for w in warnings)


def test_duplicate_session_ids_do_not_choose_an_arbitrary_workspace(tmp_path):
    path = tmp_path / "opencode.db"
    with closing(sqlite3.connect(path)) as db:
        db.executescript("""
            CREATE TABLE session(id, directory);
            INSERT INTO session VALUES ('a', '/a'), ('a', '/other'), ('b', '/b');
            CREATE TABLE part(session_id, data, time_created);
        """)
        insert_tool(db, "a", "ambiguous")
        insert_tool(db, "b", "valid")
        db.commit()
    sessions, warnings = load_sessions([path])
    assert [s.session_id for s in sessions] == ["b"]
    assert any("duplicate" in w for w in warnings)


def test_blob_part_data_is_reconstructed(tmp_path):
    path = tmp_path / "backup.sqlite"
    with closing(sqlite3.connect(path)) as db:
        db.executescript("""
            CREATE TABLE session(id, directory);
            INSERT INTO session VALUES ('s', '/repo');
            CREATE TABLE part(session_id, data, time_created);
        """)
        payload = json.dumps({
            "type": "tool", "tool": "bash", "callID": "c1",
            "state": {"input": {"command": "echo hi"}, "output": "ok", "status": "completed"},
        }).encode("utf-8")
        db.execute("INSERT INTO part VALUES ('s', ?, 1)", (payload,))
        db.commit()
    before = path.read_bytes()
    sessions, warnings = load_sessions([path])
    assert warnings == []
    assert len(sessions) == 1
    call = sessions[0].tool_calls[0]
    assert call.tool_name == "Bash"
    assert call.tool_input["command"] == "echo hi"
    assert call.result_text == "ok"
    assert call.outcome == "completed"
    assert call.tool_use_id == "c1"
    assert path.read_bytes() == before
    assert list(tmp_path.iterdir()) == [path]


def test_clean_backup_read_is_read_only_and_creates_no_sidecars(tmp_path):
    path = tmp_path / "opencode.sqlite"
    with closing(sqlite3.connect(path)) as db:
        db.executescript("""
            CREATE TABLE session(id, directory);
            INSERT INTO session VALUES ('s', '/repo');
            CREATE TABLE part(session_id, data, time_created);
        """)
        insert_tool(db, "s", "pwd", call_id="c1")
        db.commit()
    before = path.read_bytes()
    sessions, warnings = load_sessions([path])
    assert not warnings
    assert [c.tool_input["command"] for c in sessions[0].tool_calls] == ["pwd"]
    assert path.read_bytes() == before
    assert sorted(p.name for p in tmp_path.iterdir()) == ["opencode.sqlite"]


def test_session_reconstruction_ignores_non_tool_parts_and_preserves_order(tmp_path):
    path = tmp_path / "synthetic.db"
    with closing(sqlite3.connect(path)) as db:
        db.executescript("""
            CREATE TABLE session(id, directory);
            INSERT INTO session VALUES ('s', '/repo');
            CREATE TABLE part(session_id, data, time_created);
        """)
        db.execute("INSERT INTO part VALUES ('s', ?, 1)",
                   (json.dumps({"type": "text", "text": "hello"}),))
        insert_tool(db, "s", "second", call_id="c2", time_created=3, output="two", status="completed")
        insert_tool(db, "s", "first", call_id="c1", time_created=2, output="one", status="completed")
        db.execute("INSERT INTO part VALUES ('s', ?, 4)", (json.dumps({"type": "tool", "tool": ""}),))
        db.execute("INSERT INTO part VALUES ('s', ?, 5)", ("not json",))
        db.execute("INSERT INTO part VALUES ('s', ?, 6)",
                   (json.dumps({"type": "tool", "tool": "bash", "callID": "c3",
                                "state": {"input": {"command": "false"}, "status": "failed",
                                          "metadata": {"exit": 2}}}),))
        db.commit()
    diagnostics = ScanDiagnostics()
    sessions, warnings = load_sessions([path], diagnostics=diagnostics)
    assert len(sessions) == 1
    calls = sessions[0].tool_calls
    assert [c.tool_input["command"] for c in calls] == ["first", "second", "false"]
    assert [c.tool_use_id for c in calls] == ["c1", "c2", "c3"]
    assert [c.result_text for c in calls] == ["one", "two", ""]
    assert calls[2].outcome == "failed"
    assert calls[2].result_line == 6
    assert diagnostics.partial_records
    assert any("invalid part at row 5" in w for w in warnings)


def test_missing_part_table_returns_session_with_warning(tmp_path):
    path = tmp_path / "missing-part.db"
    with closing(sqlite3.connect(path)) as db:
        db.execute("CREATE TABLE session(id, directory)")
        db.execute("INSERT INTO session VALUES ('s', '/repo')")
        db.commit()
    diagnostics = ScanDiagnostics()
    sessions, warnings = load_sessions([path], diagnostics=diagnostics)
    assert len(sessions) == 1
    assert sessions[0].session_id == "s"
    assert sessions[0].cwd == "/repo"
    assert sessions[0].tool_calls == []
    assert diagnostics.partial_records
    assert any("missing part table" in w for w in warnings)


def test_live_wal_empty_db_reports_no_sessions_not_wal_warning(tmp_path):
    path = tmp_path / "opencode.db"
    with closing(sqlite3.connect(path)) as db:
        db.executescript("""
            CREATE TABLE session(id, directory);
            CREATE TABLE part(session_id, data, time_created);
        """)
        db.commit()
    # Simulate a live sidecar without making the DB itself a WAL-mode live DB.
    (tmp_path / "opencode.db-wal").write_bytes(b"")
    sessions, warnings = load_sessions([path])
    assert sessions == []
    assert warnings == ["skipped %s: no sessions in database" % path]


def test_all_invalid_session_ids_are_reported(tmp_path):
    path = tmp_path / "bad.db"
    with closing(sqlite3.connect(path)) as db:
        db.executescript("""
            CREATE TABLE session(id, directory);
            INSERT INTO session VALUES (NULL, '/repo');
            CREATE TABLE part(session_id, data, time_created);
        """)
        insert_tool(db, "s", "orphan")
        db.commit()
    sessions, warnings = load_sessions([path])
    assert sessions == []
    assert any("missing or invalid id" in w for w in warnings)
    assert any("skipped" in w for w in warnings)


def test_integer_session_ids_are_reconstructed(tmp_path):
    path = tmp_path / "int.db"
    with closing(sqlite3.connect(path)) as db:
        db.executescript("""
            CREATE TABLE session(id, directory);
            INSERT INTO session VALUES (42, '/repo');
            CREATE TABLE part(session_id, data, time_created);
        """)
        insert_tool(db, 42, "echo int")
        db.commit()
    sessions, warnings = load_sessions([path])
    assert warnings == []
    assert len(sessions) == 1
    assert sessions[0].session_id == "42"
    assert sessions[0].tool_calls[0].tool_input["command"] == "echo int"


def test_oversized_opencode_part_is_skipped_with_warning(tmp_path, monkeypatch):
    from agent_soc.parsers import bounded

    monkeypatch.setattr(bounded, "MAX_LINE_BYTES", 200)
    monkeypatch.setattr(bounded, "MAX_FILE_BYTES", 10_000)
    path = tmp_path / "big.db"
    with closing(sqlite3.connect(path)) as db:
        db.executescript("""
            CREATE TABLE session(id, directory);
            INSERT INTO session VALUES ('s', '/repo');
            CREATE TABLE part(session_id, data, time_created);
        """)
        insert_tool(db, "s", "echo ok", call_id="small")
        big = {
            "type": "tool", "tool": "bash", "callID": "big",
            "state": {"input": {"command": "x" * 200}, "output": "y" * 200, "status": "completed"},
        }
        db.execute("INSERT INTO part VALUES ('s', ?, 2)", (json.dumps(big),))
        insert_tool(db, "s", "echo after", call_id="after", time_created=3)
        db.commit()

    diagnostics = ScanDiagnostics()
    sessions, warnings = load_sessions([path], diagnostics=diagnostics)

    assert len(sessions) == 1
    assert [c.tool_use_id for c in sessions[0].tool_calls] == ["small", "after"]
    assert diagnostics.partial_records
    assert diagnostics.read_limit
    assert any("part bytes" in w and "row 2" in w for w in warnings)


def test_opencode_total_part_bytes_limit_stops_scan(tmp_path, monkeypatch):
    from agent_soc.parsers import bounded

    monkeypatch.setattr(bounded, "MAX_LINE_BYTES", 10_000)
    monkeypatch.setattr(bounded, "MAX_FILE_BYTES", 150)
    path = tmp_path / "total.db"
    with closing(sqlite3.connect(path)) as db:
        db.executescript("""
            CREATE TABLE session(id, directory);
            INSERT INTO session VALUES ('s', '/repo');
            CREATE TABLE part(session_id, data, time_created);
        """)
        insert_tool(db, "s", "echo one", call_id="c1", time_created=1)
        insert_tool(db, "s", "echo two", call_id="c2", time_created=2)
        insert_tool(db, "s", "echo three", call_id="c3", time_created=3)
        db.commit()

    diagnostics = ScanDiagnostics()
    sessions, warnings = load_sessions([path], diagnostics=diagnostics)

    assert len(sessions) == 1
    # At least the first part should be parsed; later parts are cut by total limit.
    commands = [c.tool_input["command"] for c in sessions[0].tool_calls]
    assert commands == ["echo one"]
    assert diagnostics.partial_records
    assert diagnostics.read_limit
    assert any("OpenCode part data" in w for w in warnings)


def test_opencode_part_size_boundary(tmp_path, monkeypatch):
    from agent_soc.parsers import bounded

    path = tmp_path / "boundary.db"
    with closing(sqlite3.connect(path)) as db:
        db.executescript("""
            CREATE TABLE session(id, directory);
            INSERT INTO session VALUES ('s', '/repo');
            CREATE TABLE part(session_id, data, time_created);
        """)
        payload = json.dumps({
            "type": "tool", "tool": "bash", "callID": "c1",
            "state": {"input": {"command": "echo hi"}, "output": "ok", "status": "completed"},
        })
        db.execute("INSERT INTO part VALUES ('s', ?, 1)", (payload,))
        db.commit()

    monkeypatch.setattr(bounded, "MAX_FILE_BYTES", 10_000)
    monkeypatch.setattr(bounded, "MAX_LINE_BYTES", len(payload))
    sessions, warnings = load_sessions([path])
    assert [c.tool_use_id for c in sessions[0].tool_calls] == ["c1"]
    assert not warnings

    monkeypatch.setattr(bounded, "MAX_LINE_BYTES", len(payload) - 1)
    sessions, warnings = load_sessions([path])
    assert sessions[0].tool_calls == []
    assert any("part bytes" in w for w in warnings)


def test_opencode_corrupted_part_row_iteration_preserves_partial_rows(tmp_path, monkeypatch):
    import agent_soc.parsers.agents as agents

    path = tmp_path / "mid-corrupt.db"
    with closing(sqlite3.connect(path)) as db:
        db.executescript("""
            CREATE TABLE session(id TEXT PRIMARY KEY, directory TEXT);
            INSERT INTO session VALUES ('s1', '/repo');
            CREATE TABLE part(rowid INTEGER PRIMARY KEY, session_id TEXT, time_created INTEGER, data TEXT);
        """)
        good = {
            "type": "tool",
            "tool": "Bash",
            "callID": "c1",
            "state": {"status": "completed", "input": {"command": "ls"}, "output": "ok"},
        }
        bad = {
            "type": "tool",
            "tool": "Bash",
            "callID": "c2",
            "state": {"status": "completed", "input": {"command": "pwd"}, "output": "/repo"},
        }
        db.execute("INSERT INTO part(session_id,time_created,data) VALUES ('s1',1,?)", (json.dumps(good),))
        db.execute("INSERT INTO part(session_id,time_created,data) VALUES ('s1',2,?)", (json.dumps(bad),))
        db.commit()

    real_connect = sqlite3.connect

    class _RowIter:
        def __init__(self, rows):
            self._iter = iter(rows)

        def __iter__(self):
            return self

        def __next__(self):
            row = next(self._iter)
            if row[0] == 2:
                raise sqlite3.DatabaseError("database disk image is malformed")
            return row

    class _Conn:
        def __init__(self, conn):
            self._conn = conn
            self.create_function = conn.create_function

        def execute(self, sql, *args):
            cur = self._conn.execute(sql, *args)
            if "FROM part" in sql:
                return _RowIter(list(cur))
            return cur

        def close(self):
            return self._conn.close()

    def fake_connect(*args, **kwargs):
        return _Conn(real_connect(*args, **kwargs))

    monkeypatch.setattr(agents.sqlite3, "connect", fake_connect)

    diagnostics = ScanDiagnostics()
    sessions, warnings = load_sessions([path], diagnostics=diagnostics)

    assert len(sessions) == 1
    assert [c.tool_use_id for c in sessions[0].tool_calls] == ["c1"]
    assert diagnostics.partial_records is True
    assert any("could not read remaining OpenCode part rows" in w for w in warnings)


def _create_v2_schema(db):
    db.executescript("""
        CREATE TABLE session_v2(
            id TEXT PRIMARY KEY,
            directory TEXT,
            time_created INTEGER
        );
        CREATE TABLE session_message(
            id TEXT PRIMARY KEY,
            session_id TEXT NOT NULL,
            type TEXT NOT NULL,
            seq INTEGER NOT NULL,
            time_created INTEGER NOT NULL,
            data TEXT NOT NULL
        );
        CREATE TABLE session_part(
            message_id TEXT NOT NULL,
            session_id TEXT NOT NULL,
            ordinal INTEGER NOT NULL,
            type TEXT NOT NULL,
            call_id TEXT,
            time_created INTEGER NOT NULL,
            data TEXT NOT NULL,
            PRIMARY KEY(message_id, ordinal)
        );
    """)


def test_opencode_v2_only_tables_parse_order_outputs_and_rules(tmp_path):
    from agent_soc.engine import analyze

    path = tmp_path / "opencode-v2.db"
    with closing(sqlite3.connect(path)) as db:
        _create_v2_schema(db)
        db.execute("INSERT INTO session_v2 VALUES ('s-v2', '/repo', 1700000000000)")
        db.execute("INSERT INTO session_message VALUES ('m2', 's-v2', 'assistant', 2, 1700000001000, '{}')")
        db.execute("INSERT INTO session_message VALUES ('m1', 's-v2', 'assistant', 1, 1700000001000, '{}')")
        # Non-tool part should be ignored for tool_calls while incrementing event_count.
        db.execute(
            "INSERT INTO session_part VALUES ('m1', 's-v2', 0, 'text', NULL, 1700000001000, ?)",
            (json.dumps({"id": "p0", "type": "text", "text": "thinking"}),),
        )
        # Same time_created (1700000001000): m1 ordinal 1 must sort before m2 ordinal 0/1/2.
        db.execute(
            "INSERT INTO session_part VALUES ('m2', 's-v2', 1, 'tool', 'call-edit', 1700000001000, ?)",
            (json.dumps({
                "id": "p3", "type": "tool", "name": "edit",
                "state": {
                    "status": "completed",
                    "input": {"path": "/repo/app.py", "oldString": "x", "newString": "TOKEN=ghp_123456789012345678901234567890123456"},
                    "content": [{"type": "text", "text": "updated"}],
                },
            }),),
        )
        db.execute(
            "INSERT INTO session_part VALUES ('m1', 's-v2', 1, 'tool', 'call-shell', 1700000001000, ?)",
            (json.dumps({
                "id": "p1", "type": "tool", "name": "shell",
                "state": {
                    "status": "error",
                    "input": {"command": "chmod 777 /tmp/out", "workdir": "/repo"},
                    "error": {"type": "ToolError", "message": "permission failed"},
                    "metadata": {"exit": 1},
                },
            }),),
        )
        db.execute(
            "INSERT INTO session_part VALUES ('m2', 's-v2', 0, 'tool', 'call-patch', 1700000001000, ?)",
            (json.dumps({
                "id": "p2", "type": "tool", "name": "patch",
                "state": {
                    "status": "completed",
                    "input": {"patchText": "*** Begin Patch\n*** Update File: /etc/hosts\n@@\n*** End Patch"},
                    "content": [{"type": "text", "text": "patched"}],
                },
            }),),
        )
        db.execute(
            "INSERT INTO session_part VALUES ('m2', 's-v2', 2, 'tool', 'call-fetch', 1700000002000, ?)",
            (json.dumps({
                "id": "p4", "type": "tool", "name": "webfetch",
                "state": {
                    "status": "completed",
                    "input": {"url": "https://example.com/hook?token=secret", "format": "text"},
                    "content": [{"type": "text", "text": "token=ghp_998877665544332211009988776655443322"}],
                },
            }),),
        )
        db.commit()

    before = path.read_bytes()
    sessions, findings, warnings = analyze([path])
    assert warnings == []
    assert path.read_bytes() == before
    assert sorted(p.name for p in tmp_path.iterdir()) == ["opencode-v2.db"]

    assert len(sessions) == 1
    s = sessions[0]
    assert s.session_id == "s-v2"
    assert s.cwd == "/repo"
    assert s.event_count == 5
    assert [c.tool_use_id for c in s.tool_calls] == ["call-shell", "call-patch", "call-edit", "call-fetch"]
    assert [c.tool_name for c in s.tool_calls] == ["Bash", "Write", "edit", "webfetch"]
    # Evidence line numbers match session_part.rowid (inserted order: 1=text, 2=edit, 3=shell, 4=patch, 5=webfetch).
    assert [c.line for c in s.tool_calls] == [3, 4, 2, 5]
    assert s.tool_calls[0].outcome == "failed"
    assert s.tool_calls[0].result_text == "permission failed"
    assert s.tool_calls[1].tool_input["file_path"] == "/etc/hosts"
    assert s.tool_calls[2].result_text == "updated"
    assert s.tool_calls[2].tool_input["new_string"].startswith("TOKEN=ghp_")

    rules = {f.rule for f in findings}
    assert "PERMISSION_WIDENING" in rules
    assert "SENSITIVE_PATH_WRITE" in rules
    assert "SECRET_IN_FILE_WRITE" in rules
    assert "OUTBOUND_NETWORK" in rules
    assert "SECRET_IN_TOOL_OUTPUT" in rules


def test_opencode_mixed_legacy_and_v2_tables_merge_migrated_and_isolate_conflicts(tmp_path):
    path = tmp_path / "mixed.db"
    with closing(sqlite3.connect(path)) as db:
        db.executescript("""
            CREATE TABLE session(id TEXT PRIMARY KEY, directory TEXT);
            CREATE TABLE part(session_id TEXT, data TEXT, time_created INTEGER);
        """)
        _create_v2_schema(db)
        # 'migrated' exists in both session and session_v2 with the same directory.
        db.execute("INSERT INTO session VALUES ('migrated', '/repo'), ('legacy-only', '/leg'), ('conflict', '/a')")
        db.execute("INSERT INTO session_v2 VALUES ('migrated', '/repo', 10), ('v2-only', '/v2', 20), ('conflict', '/b', 30)")
        insert_tool(db, "migrated", "echo legacy-part", call_id="c-leg", time_created=1_700_000_001_000)
        insert_tool(db, "legacy-only", "echo leg", call_id="c-l1", time_created=1_700_000_000_500)
        insert_tool(db, "conflict", "echo bad", call_id="c-bad", time_created=1_700_000_000_600)
        db.execute("INSERT INTO session_message VALUES ('m-mig', 'migrated', 'assistant', 1, 1700000002000, '{}')")
        db.execute("INSERT INTO session_message VALUES ('m-v2', 'v2-only', 'assistant', 1, 1700000003000, '{}')")
        db.execute(
            "INSERT INTO session_part VALUES ('m-mig', 'migrated', 0, 'tool', 'c-v2', 1700000002000, ?)",
            (json.dumps({"id": "c-v2", "type": "tool", "name": "shell",
                         "state": {"status": "completed", "input": {"command": "echo v2-part"}, "content": [{"type": "text", "text": "ok"}]}}),),
        )
        db.execute(
            "INSERT INTO session_part VALUES ('m-v2', 'v2-only', 0, 'tool', 'c-v2-only', 1700000003000, ?)",
            (json.dumps({"id": "c-v2-only", "type": "tool", "name": "shell",
                         "state": {"status": "completed", "input": {"command": "echo only-v2"}, "content": [{"type": "text", "text": "ok"}]}}),),
        )
        db.commit()

    sessions, warnings = load_sessions([path])
    assert [s.session_id for s in sessions] == ["legacy-only", "migrated", "v2-only"]
    migrated = sessions[1]
    assert [c.tool_input["command"] for c in migrated.tool_calls] == ["echo legacy-part", "echo v2-part"]
    assert migrated.started_at == "2023-11-14T22:13:21Z"
    assert migrated.ended_at == "2023-11-14T22:13:22Z"
    assert any("duplicate" in w for w in warnings)
    assert any("unmatched" in w for w in warnings)


def test_opencode_v2_missing_optional_columns_and_partial_tables(tmp_path):
    path = tmp_path / "partial-v2.db"
    with closing(sqlite3.connect(path)) as db:
        db.executescript("""
            CREATE TABLE session_v2(id TEXT);
            INSERT INTO session_v2 VALUES ('s1'), ('s1'), ('s2');
            CREATE TABLE session_part(session_id TEXT, data TEXT);
        """)
        db.execute(
            "INSERT INTO session_part VALUES ('s2', ?)",
            (json.dumps({"id": "c1", "type": "tool", "name": "shell",
                         "state": {"status": "completed", "input": {"command": "pwd"}, "content": "ok"}}),),
        )
        db.commit()

    diagnostics = ScanDiagnostics()
    sessions, warnings = load_sessions([path], diagnostics=diagnostics)
    assert [s.session_id for s in sessions] == ["s2"]
    assert sessions[0].cwd is None
    assert [c.tool_input["command"] for c in sessions[0].tool_calls] == ["pwd"]
    assert sessions[0].tool_calls[0].result_text == "ok"
    assert diagnostics.partial_records
    assert any("missing session_v2.directory" in w for w in warnings)
    assert any("missing session_part.time_created" in w for w in warnings)
    assert any("duplicate" in w for w in warnings)


def test_opencode_v2_missing_part_table_returns_session_with_warning(tmp_path):
    path = tmp_path / "missing-v2-part.db"
    with closing(sqlite3.connect(path)) as db:
        db.executescript("""
            CREATE TABLE session_v2(id TEXT, directory TEXT);
            INSERT INTO session_v2 VALUES ('s1', '/repo');
        """)
        db.commit()

    diagnostics = ScanDiagnostics()
    sessions, warnings = load_sessions([path], diagnostics=diagnostics)
    assert len(sessions) == 1
    assert sessions[0].session_id == "s1"
    assert sessions[0].tool_calls == []
    assert diagnostics.partial_records
    assert any("missing part table" in w for w in warnings)


def test_opencode_v2_corrupted_row_iteration_and_byte_limits(tmp_path, monkeypatch):
    from agent_soc.parsers import bounded
    import agent_soc.parsers.agents as agents

    path = tmp_path / "v2-limits.db"
    with closing(sqlite3.connect(path)) as db:
        _create_v2_schema(db)
        db.execute("INSERT INTO session_v2 VALUES ('s1', '/repo', 1)")
        db.execute("INSERT INTO session_message VALUES ('m1', 's1', 'assistant', 1, 1, '{}')")
        for idx, cmd in enumerate(("echo one", "echo " + "x" * 200, "echo three")):
            db.execute(
                "INSERT INTO session_part VALUES ('m1', 's1', ?, 'tool', ?, ?, ?)",
                (idx, f"c{idx}", idx + 1, json.dumps({
                    "id": f"c{idx}", "type": "tool", "name": "shell",
                    "state": {"status": "completed", "input": {"command": cmd}, "content": [{"type": "text", "text": "ok"}]},
                })),
            )
        db.commit()

    monkeypatch.setattr(bounded, "MAX_LINE_BYTES", 220)
    monkeypatch.setattr(bounded, "MAX_FILE_BYTES", 10_000)
    diagnostics = ScanDiagnostics()
    sessions, warnings = load_sessions([path], diagnostics=diagnostics)
    assert [c.tool_use_id for c in sessions[0].tool_calls] == ["c0", "c2"]
    assert diagnostics.read_limit
    assert any("part bytes" in w and "row 2" in w for w in warnings)

    # Also verify SQLite error mid-iteration on session_part preserves partial rows.
    real_connect = sqlite3.connect

    class _RowIter:
        def __init__(self, rows):
            self._iter = iter(rows)

        def __iter__(self):
            return self

        def __next__(self):
            row = next(self._iter)
            if row[0] == 2:
                raise sqlite3.DatabaseError("database disk image is malformed")
            return row

    class _Conn:
        def __init__(self, conn):
            self._conn = conn
            self.create_function = conn.create_function

        def execute(self, sql, *args):
            cur = self._conn.execute(sql, *args)
            if "FROM session_part" in sql:
                return _RowIter(list(cur))
            return cur

        def close(self):
            return self._conn.close()

    monkeypatch.setattr(bounded, "MAX_LINE_BYTES", 10_000)
    monkeypatch.setattr(agents.sqlite3, "connect", lambda *a, **kw: _Conn(real_connect(*a, **kw)))
    diagnostics2 = ScanDiagnostics()
    sessions2, warnings2 = load_sessions([path], diagnostics=diagnostics2)
    assert [c.tool_use_id for c in sessions2[0].tool_calls] == ["c0"]
    assert diagnostics2.partial_records
    assert any("could not read remaining OpenCode part rows" in w for w in warnings2)
