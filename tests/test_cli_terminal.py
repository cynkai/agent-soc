"""Human terminal presentation and real process stream boundaries."""

import json
import os
from pathlib import Path
import subprocess
import sys

import pytest

from agent_soc.cli import main

CLI = [sys.executable, "-m", "agent_soc"]
FIXTURE = Path(__file__).parent / "fixtures" / "claude_code_suspicious.jsonl"


@pytest.mark.skipif(os.name == "nt", reason="Windows reports a closed pipe as EINVAL")
@pytest.mark.parametrize("args, code", [
    (["rules"], 0), (["demo"], 0), (["--help"], 0),
    (["scan", str(FIXTURE), "--summary", "--no-config", "--fail-on", "high"], 2),
])
def test_closed_reader(args, code):
    reader, writer = os.pipe()
    os.close(reader)
    try:
        result = subprocess.run([*CLI, *args], stdout=writer, stderr=subprocess.PIPE)
    finally:
        os.close(writer)
    assert result.returncode == code
    assert result.stderr == b""


@pytest.mark.parametrize("args, code", [
    (["rules"], 0),
    (["demo"], 0),
    (["scan", str(FIXTURE), "--no-config", "--fail-on", "high"], 2),
])
def test_ascii_redirect(args, code):
    result = subprocess.run(
        [*CLI, *args], env=dict(os.environ, PYTHONIOENCODING="ascii:strict"),
        capture_output=True,
    )
    assert result.stderr == subprocess.run([*CLI, *args], capture_output=True).stderr
    assert result.returncode == code
    assert "agent-soc" in result.stdout.decode("ascii")


def test_sessions_narrow_and_redirected(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    name = "한글기록.jsonl"
    Path(name).touch()
    args = ["sessions", "--claude-dir", "."]
    monkeypatch.setenv("COLUMNS", "48")
    assert main(args) == 0
    assert f"claude-code  {name}" in capsys.readouterr().out
    monkeypatch.setattr(sys.stdout, "isatty", lambda: True)
    assert main(args) == 0
    assert f"\n  0 B  claude-code\n  {name}\n" in capsys.readouterr().out
    assert main([*args, "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["sessions"][0]["transcript"] == name


@pytest.mark.skipif(os.name == "nt", reason="Control characters in POSIX filenames")
def test_sessions_controls_are_visible_only_in_human_format(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    name = "a\n\x1b[31m\u202eb.jsonl"
    Path(name).touch()
    args = ["sessions", "--claude-dir", "."]
    assert main(args) == 0
    assert r"a\n\x1b[31m\u202eb.jsonl" in capsys.readouterr().out
    assert main([*args, "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["sessions"][0]["transcript"] == name
