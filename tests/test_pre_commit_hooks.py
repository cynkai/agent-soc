"""Validate .pre-commit-hooks.yaml against the real CLI."""

from __future__ import annotations

import json
import os
import re
import shlex
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

from agent_soc.cli import EXIT_FINDINGS, EXIT_OK, build_parser, main

try:
    import tomllib
except ModuleNotFoundError:  # Python 3.10
    import tomli as tomllib

ROOT = Path(__file__).resolve().parent.parent
SRC = ROOT / "src"
MANIFEST = ROOT / ".pre-commit-hooks.yaml"
EXAMPLES = ROOT / "examples" / "config-audit"


def load_hooks() -> list[dict]:
    data = yaml.safe_load(MANIFEST.read_text(encoding="utf-8"))
    assert isinstance(data, list) and data
    return data


def hook_by_id(hooks: list[dict], hook_id: str) -> dict:
    matches = [hook for hook in hooks if hook.get("id") == hook_id]
    assert len(matches) == 1, f"expected exactly one {hook_id} hook"
    return matches[0]


def entry_argv(hook: dict) -> list[str]:
    argv = shlex.split(hook["entry"])
    assert argv[0] == "agent-soc"
    return argv[1:]


def test_manifest_structure_and_console_script() -> None:
    pyproject = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    assert pyproject["project"]["scripts"]["agent-soc"] == "agent_soc.cli:main"

    hooks = load_hooks()
    ids = [hook["id"] for hook in hooks]
    assert len(ids) == len(set(ids))
    assert {"agent-soc", "agent-soc-mcp", "agent-soc-skill"} <= set(ids)

    for hook in hooks:
        assert hook["language"] == "python"
        assert hook["entry"]
        assert hook["name"]
        re.compile(hook["files"])
        parsed = build_parser().parse_args([*entry_argv(hook), "sample"])
        assert "sample" in (getattr(parsed, "paths", []) or getattr(parsed, "files", []))

    scan = hook_by_id(hooks, "agent-soc")
    assert scan["pass_filenames"] is True
    assert scan["types"] == ["file"]
    argv = entry_argv(scan)
    assert argv[0] == "scan"
    assert argv[-1] == "--"
    assert "--fail-on" in argv


def test_scan_hook_entry_gates_cli(clean_fixture: Path, suspicious_fixture: Path, capsys) -> None:
    argv = entry_argv(hook_by_id(load_hooks(), "agent-soc"))
    parsed = build_parser().parse_args([*argv, "session.jsonl"])
    assert parsed.command == "scan"
    assert parsed.paths == ["session.jsonl"]
    assert parsed.fail_on == "high"

    assert main([*argv, str(clean_fixture)]) == EXIT_OK
    capsys.readouterr()

    assert main([*argv, str(suspicious_fixture)]) == EXIT_FINDINGS
    out = capsys.readouterr().out
    assert "# agent-soc session audit report" in out
    assert "sk-proj-AbCdEf1234567890XyZ9876543210" not in out


def test_scan_hook_entry_runs_in_subprocess(
    clean_fixture: Path, suspicious_fixture: Path, tmp_path: Path
) -> None:
    """pre-commit executes `entry` as a command with appended filenames."""
    env = {**os.environ, "PYTHONPATH": str(SRC)}
    cmd = [sys.executable, "-m", "agent_soc", *entry_argv(hook_by_id(load_hooks(), "agent-soc"))]

    clean = subprocess.run([*cmd, str(clean_fixture)], env=env, capture_output=True, text=True, timeout=60)
    assert clean.returncode == EXIT_OK, clean.stderr

    gated = subprocess.run([*cmd, str(suspicious_fixture)], env=env, capture_output=True, text=True, timeout=60)
    assert gated.returncode == EXIT_FINDINGS, gated.stderr
    assert "agent-soc session audit report" in gated.stdout

    dash_path = tmp_path / "-session.jsonl"
    shutil.copy(clean_fixture, dash_path)
    dashed = subprocess.run([*cmd, dash_path.name], cwd=tmp_path, env=env, capture_output=True, text=True, timeout=60)
    assert dashed.returncode == EXIT_OK, dashed.stderr


@pytest.mark.parametrize(
    ("hook_id", "example"),
    [("agent-soc-mcp", "mcp.json"), ("agent-soc-skill", "SKILL.md")],
)
def test_config_audit_hook_entries_gate_cli(hook_id: str, example: str, capsys) -> None:
    argv = entry_argv(hook_by_id(load_hooks(), hook_id))
    assert build_parser().parse_args([*argv, "sample"]).fail_on == "findings"
    assert main([*argv, str(EXAMPLES / example)]) == 1
    assert json.loads(capsys.readouterr().out)["path"] == str(EXAMPLES / example)


def test_hook_file_filters() -> None:
    hooks = {hook["id"]: re.compile(hook["files"]) for hook in load_hooks()}
    scan = hooks["agent-soc"]
    for path in ("sessions/a.jsonl", "rollout.jsonl.zst", "opencode.db", "state.sqlite3",
                 "history/session-2026.json", "api_conversation_history.json"):
        assert scan.search(path), path
    for path in (".mcp.json", "SKILL.md", "README.md", "pyproject.toml", "config.json"):
        assert not scan.search(path), path
    assert hooks["agent-soc-mcp"].search(".mcp.json")
    assert hooks["agent-soc-mcp"].search("service/.mcp.json")
    assert hooks["agent-soc-skill"].search("SKILL.md")
    assert hooks["agent-soc-skill"].search("skills/demo/SKILL.md")


def test_the_ci_guide_documents_pre_commit_hooks() -> None:
    guide = (ROOT / "docs/ci.md").read_text(encoding="utf-8")
    assert ".pre-commit-config.yaml" in guide
    assert "pre-commit install" in guide
    for hook_id in ("agent-soc", "agent-soc-mcp", "agent-soc-skill"):
        assert f"- id: {hook_id}" in guide
