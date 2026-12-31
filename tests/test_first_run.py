"""A computer without any sessions gets a hint, for every agent and every command."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import pytest

from agent_soc.catalog import SOURCES

SRC = Path(__file__).resolve().parents[1] / "src"


@pytest.mark.parametrize("source", SOURCES)
@pytest.mark.parametrize("command", [
    ["sessions"], ["sessions", "--json"], ["sessions", "--since", "7d"],
    ["scan", "--latest"], ["scan", "--since", "7d"], ["replay", "--latest", "-o", "x.html"],
], ids=" ".join)
def test_no_sessions_yet(tmp_path, command, source):
    environment = {"HOME": str(tmp_path), "USERPROFILE": str(tmp_path), "PYTHONPATH": str(SRC)}
    result = subprocess.run(
        [sys.executable, "-m", "agent_soc", *command, "--source", source],
        cwd=tmp_path, env=environment, capture_output=True, text=True, timeout=60,
    )
    assert "Traceback" not in result.stderr, result.stderr
    assert result.returncode in {0, 1}
    assert result.stdout or result.stderr.startswith("agent-soc")
