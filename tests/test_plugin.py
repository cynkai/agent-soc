"""Check the Claude Code plugin without reading any session files."""

import json
import os
import subprocess
from pathlib import Path

import pytest

from agent_soc import __version__
from agent_soc.cli import build_parser

ROOT = Path(__file__).resolve().parents[1]
MANIFESTS = ROOT / ".claude-plugin"
MARKET = json.loads((MANIFESTS / "marketplace.json").read_text(encoding="utf-8"))
PLUGIN = json.loads((MANIFESTS / "plugin.json").read_text(encoding="utf-8"))


def test_plugin_layout():
    assert MARKET["name"] == "agent-soc-marketplace"
    assert MARKET["owner"]["name"]
    (entry,) = MARKET["plugins"]
    assert entry["name"] == PLUGIN["name"] == "agent-soc"
    assert entry["source"].startswith("./")
    root = (ROOT / entry["source"]).resolve()
    assert root == ROOT
    assert (root / "skills/agent-soc/SKILL.md").is_file()
    for manifest in (entry, PLUGIN):
        if "version" in manifest:
            assert manifest["version"] == __version__


@pytest.mark.parametrize("command", ["hook", "mcp"])
def test_plugin_commands(command, tmp_path):
    if command == "hook":
        (group,) = PLUGIN["hooks"]["SessionEnd"]
        (hook,) = group["hooks"]
        assert hook["type"] == "command"
        argv = ["sh", "-c", hook["command"]]
    else:
        server = PLUGIN["mcpServers"]["agent-soc"]
        argv = [server["command"], *server["args"]]
    assert argv[:2] == ["sh", "-c"]
    assert f"exec agent-soc {command}" in argv[2]
    assert build_parser().parse_args([command]).command == command
    if os.name != "posix":
        return

    def invoke():
        return subprocess.run(
            ["/bin/sh", *argv[1:]],
            env={"PATH": str(tmp_path)},
            input="synthetic\n",
            text=True,
            capture_output=True,
            timeout=5,
        )

    missing = invoke()
    assert missing.returncode == (2 if command == "hook" else 1)
    assert "pip install agent-soc" in missing.stderr
    assert not missing.stdout

    stub = tmp_path / "agent-soc"
    stub.write_text('#!/bin/sh\nread line\necho "$* $line"\nexit 2\n', encoding="utf-8")
    stub.chmod(0o700)
    result = invoke()
    assert result.returncode == 2
    assert result.stdout == f"{command} synthetic\n"
    assert not result.stderr
