"""SCREEN_CAPTURE_COMMAND: detect obvious screen-capture commands."""

from __future__ import annotations

import pytest

from agent_soc.models import Session, ToolCall
from agent_soc.policy import Policy
from agent_soc.rules import RULE_INDEX, run_rules

RULE = "SCREEN_CAPTURE_COMMAND"


def scan(command: str, *, cwd: str = "/work/app", policy: Policy | None = None):
    call = ToolCall(
        "claude",
        "/logs/s.jsonl",
        1,
        1,
        "Bash",
        {"command": command},
        "s",
        cwd=cwd,
    )
    session = Session("claude", "/logs/s.jsonl", "s", cwd, tool_calls=[call])
    return [f for f in run_rules([session], policy or Policy()) if f.rule == RULE]


def test_rule_registered():
    meta = RULE_INDEX[RULE]
    assert meta.category in {"credential-exfiltration", "execution"}
    assert meta.default_severity.value == "medium"
    assert "screen" in meta.description.lower()
    assert "capture" in meta.description.lower()


@pytest.mark.parametrize(
    ("command", "matched"),
    [
        ("screencapture -x /tmp/out.png", "screencapture"),
        ("screencapture -i ~/Desktop/shot.png", "screencapture"),
        ("sudo screencapture -D 1 /tmp/screen.png", "screencapture"),
        ("scrot /tmp/screen.png", "scrot"),
        ("scrot -s ~/Pictures/selection.png", "scrot"),
        ("gnome-screenshot -f /tmp/out.png", "gnome-screenshot"),
        ("gnome-screenshot -a -f /tmp/area.png", "gnome-screenshot"),
        ("import -window root /tmp/screenshot.png", "import -window"),
        ("import -window root screenshot.png", "import -window"),
        ("grim /tmp/screen.png", "grim"),
        ("grim -g \"$(slurp)\" /tmp/region.png", "grim"),
        ("slurp", "slurp"),
        ("slurp -d", "slurp"),
        ("bash -c 'screencapture -x /tmp/out.png'", "screencapture"),
        ("/usr/sbin/screencapture -x /tmp/out.png", "screencapture"),
        ("env DISPLAY=:0 scrot /tmp/screen.png", "scrot"),
    ],
)
def test_screen_capture_detected(command: str, matched: str):
    findings = scan(command)
    assert len(findings) >= 1, (command, findings)
    finding = findings[0]
    assert finding.rule == RULE
    assert finding.severity.value == "medium"
    assert finding.evidence.matched == matched
    assert finding.evidence.location == "command"
    assert finding.evidence.tool == "Bash"


@pytest.mark.parametrize(
    "command",
    [
        # Plain text mentions / not actual capture commands
        "echo screencapture is a macOS utility",
        "echo \"use scrot to take a screenshot\"",
        "printf 'gnome-screenshot can capture the screen\\n'",
        "grep -R screencapture docs/",
        "rg scrot README.md",
        "man screencapture",
        "which scrot",
        "command -v gnome-screenshot",
        "brew install scrot",
        "apt-get install gnome-screenshot",
        "pip install screenshot-tool",
        "echo grim is a wayland screenshot tool",
        # ImageMagick import used non-capture / other import forms
        "python3 -c 'import os; print(os.name)'",
        "python3 -c \"from PIL import ImageGrab; ImageGrab.grab()\"",
        "node -e \"import('fs')\"",
        # Help/version (not a capture)
        "screencapture --help",
        "flameshot config",
        # Unrelated commands
        "ls -la",
        "git status",
        "cat screenshot.png",
    ],
)
def test_benign_or_text_mentions_not_flagged(command: str):
    assert scan(command) == []


def test_does_not_flag_generic_import_without_window():
    # ImageMagick `import` without -window is not a clear screen capture.
    assert scan("import input.png output.jpg") == []


def test_rule_listed_in_catalog(capsys):
    from agent_soc.cli import EXIT_OK, main
    import json

    assert main(["rules", "--search", "SCREEN_CAPTURE_COMMAND", "--json"]) == EXIT_OK
    listed = json.loads(capsys.readouterr().out)
    assert any(entry.get("id") == "SCREEN_CAPTURE_COMMAND" for entry in listed)
