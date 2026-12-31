from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest

from agent_soc.cli import EXIT_OK, build_parser, main
from agent_soc.completion import SHELLS, completion_for, extract_commands


def test_completion_subcommand_emits_script(capsys) -> None:
    for shell in SHELLS:
        rc = main(["completion", shell])
        assert rc == EXIT_OK
        out = capsys.readouterr().out
        assert out
        assert out.endswith("\n")
        assert "agent-soc" in out


def test_completion_scripts_cover_parser_surface() -> None:
    parser = build_parser()
    global_opts, commands = extract_commands(parser)
    command_names = [c.name for c in commands]
    # Options that matter for user-facing completion.
    expected_flags = {
        "scan": ["--latest", "--source", "--format", "--fail-on", "--min-severity", "--json", "--md", "--sarif", "--junit", "--csv", "--baseline", "--write-baseline", "--strict-coverage", "--summary", "--config", "--no-config", "--policy-preset", "--workspace", "--since", "--until"],
        "sessions": ["--source", "--search", "--limit", "--json", "--claude-dir", "--codex-dir", "--opencode-db", "--since", "--until"],
        "rules": ["--json"],
        "replay": ["--demo", "--latest", "--since", "--until", "--source", "--output"],
        "demo": ["--output"],
        "config-audit": ["--example"],
        "hook": ["--min-severity", "--baseline", "--policy-preset", "--config", "--no-config"],
    }
    expected_choices = {
        "--format": ["md", "json", "sarif", "junit"],
        "--fail-on": ["none", "info", "low", "medium", "high", "critical"],
        "--min-severity": ["info", "low", "medium", "high", "critical"],
        "--policy-preset": ["default", "relaxed", "strict"],
        "--source": ["claude-code", "codex", "opencode", "all"],
    }

    for shell in SHELLS:
        script = completion_for(shell)
        for name in command_names:
            assert name in script, (shell, name)
        for cmd, flags in expected_flags.items():
            for flag in flags:
                needle = flag
                if shell == "fish" and flag.startswith("--"):
                    needle = f"-l '{flag[2:]}'"
                elif shell == "fish" and flag.startswith("-") and not flag.startswith("--"):
                    needle = f"-s '{flag[1:]}'"
                assert needle in script, (shell, cmd, flag, needle)
        for flag, values in expected_choices.items():
            for value in values:
                assert value in script, (shell, flag, value)
        # Positional/known value completions.
        assert "skill" in script and "mcp" in script
        assert "bash" in script and "zsh" in script and "fish" in script


def test_replay_completion_exposes_latest_and_since() -> None:
    parser = build_parser()
    _, commands = extract_commands(parser)
    replay = next(c for c in commands if c.name == "replay")
    flags = {flag for opt in replay.options for flag in opt.flags}
    assert {"--latest", "--since", "--until", "--source", "--demo", "--output"} <= flags


def test_completion_is_deterministic() -> None:
    for shell in SHELLS:
        assert completion_for(shell) == completion_for(shell)


@pytest.mark.parametrize("shell,cmd", [
    ("bash", ["bash", "-n"]),
    ("zsh", ["zsh", "-n"]),
    ("fish", ["fish", "-n"]),
])
def test_completion_shell_syntax(shell: str, cmd: list[str], tmp_path: Path) -> None:
    binary = shutil.which(cmd[0])
    if binary is None:
        pytest.skip(f"{cmd[0]} not installed")
    script = tmp_path / f"agent-soc.{shell}"
    script.write_text(completion_for(shell), encoding="utf-8")
    result = subprocess.run([*cmd, str(script)], capture_output=True, text=True)
    assert result.returncode == 0, result.stderr or result.stdout
