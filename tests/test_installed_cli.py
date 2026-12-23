"""Exercise the installed console script outside the source tree."""

import json
import os
import shutil
import sqlite3
import subprocess
import sysconfig
from contextlib import closing

import pytest


@pytest.mark.parametrize("source,flag", [
    ("claude-code", "--claude-dir"), ("codex", "--codex-dir"), ("opencode", "--opencode-db")
])
def test_installed_first_scan(tmp_path, clean_fixture, source, flag):
    script = shutil.which("agent-soc", path=sysconfig.get_path("scripts"))
    if not script:
        pytest.skip("Console script unavailable in this interpreter's scripts directory")
    root = tmp_path / "audit # café"
    root.mkdir()
    if source == "claude-code":
        shutil.copy(clean_fixture, root / "record.jsonl")
    elif source == "codex":
        (root / "rollout.jsonl").write_text(
            '{"type":"session_meta","payload":{"id":"sample","cwd":"/repo"}}\n',
            encoding="utf-8",
        )
    else:
        with closing(sqlite3.connect(root / "sample.sqlite")) as db:
            db.executescript("""
                CREATE TABLE session(id, directory);
                INSERT INTO session VALUES ('sample', '/repo');
                CREATE TABLE part(session_id, time_created, data);
            """)

    env = os.environ.copy()
    env.pop("PYTHONPATH", None)
    env["PYTHONIOENCODING"] = "utf-8"
    result = subprocess.run(
        [script, "scan", "--latest", "--source", source, flag, str(root), "--format", "json"],
        cwd=tmp_path, env=env, capture_output=True, encoding="utf-8", timeout=30,
    )
    assert result.returncode == 0, result.stderr
    assert [s["source"] for s in json.loads(result.stdout)["sessions"]] == [source]
