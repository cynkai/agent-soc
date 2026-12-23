"""Exercise the installed console script outside the source tree."""

import json
import os
import shutil
import sqlite3
import subprocess
import sysconfig
from contextlib import closing
from pathlib import Path

import pytest


@pytest.fixture
def cli(tmp_path):
    script = shutil.which("agent-soc", path=sysconfig.get_path("scripts"))
    if not script:
        pytest.skip("Console script unavailable in this interpreter's scripts directory")
    env = os.environ.copy()
    env.pop("PYTHONPATH", None)
    env["HOME"] = env["USERPROFILE"] = str(tmp_path)
    env["PYTHONIOENCODING"] = "utf-8"

    def run(*args):
        return subprocess.run(
            [script, *args],
            cwd=tmp_path, env=env, capture_output=True, encoding="utf-8", timeout=30,
        )
    return run


@pytest.fixture
def scan(cli):
    return lambda *args: cli("scan", *args, "--format", "json")


def test_first_run_demo(tmp_path, cli):
    assert "agent-soc demo" in cli("--help").stdout
    assert "--output" in cli("demo", "--help").stdout
    before = set(tmp_path.iterdir())
    result = cli("demo")
    assert result.returncode == 0, result.stderr
    assert "Synthetic demo" in result.stdout and "demo.jsonl" in result.stdout
    assert set(tmp_path.iterdir()) == before
    path = tmp_path / "PRIVATE café.html"
    saved = cli("demo", "-o", str(path))
    assert saved.returncode == 0, saved.stderr
    assert "Synthetic demo" in path.read_text(encoding="utf-8")
    path.write_bytes(b"sentinel")
    retry = cli("demo", "-o", str(path))
    assert retry.returncode == 2 and "PRIVATE" not in retry.stderr
    assert path.read_bytes() == b"sentinel"


def test_private_diagnostics(tmp_path, scan):
    path = tmp_path / "PRIVATE café.jsonl"
    for data in (None, b"", b"SECRET"):
        if data is not None:
            path.write_bytes(data)
        result = scan(str(path))
        assert result.returncode == 1
        assert not result.stdout and "Check" in result.stderr
        assert "PRIVATE" not in result.stderr and "SECRET" not in result.stderr


@pytest.mark.parametrize("source,flag", [
    ("claude-code", "--claude-dir"), ("codex", "--codex-dir"), ("opencode", "--opencode-db")
])
def test_installed_first_scan(tmp_path, scan, source, flag):
    root = tmp_path / "audit # café"
    root.mkdir()
    if source == "claude-code":
        shutil.copy(Path(__file__).parent / "fixtures/claude_code_clean.jsonl", root / "record.jsonl")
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

    result = scan("--latest", "--source", source, flag, str(root))
    assert result.returncode == 0, result.stderr
    assert [s["source"] for s in json.loads(result.stdout)["sessions"]] == [source]
