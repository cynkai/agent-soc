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
