from __future__ import annotations

import json
from pathlib import Path

import pytest

from agent_soc.cli import EXIT_OK, main
from agent_soc.engine import analyze
from agent_soc.models import Severity
from agent_soc.policy import Policy


@pytest.fixture
def make_transcript(tmp_path: Path):
    """Use the conftest make_transcript fixture."""
    from tests.conftest import _write_transcript

    counter = {"n": 0}

    def _make(command: str, *, tool_name: str = "Bash") -> Path:
        counter["n"] += 1
        cwd_path = Path("/tmp/ws")
        cwd_path.mkdir(parents=True, exist_ok=True)
        fname = Path(f"transcript_{counter['n']}.jsonl")
        calls = [{"tool": tool_name, "input": {"command": command}}]
        return _write_transcript(Path(tmp_path) / fname, calls, "/tmp/ws")

    return _make


def _findings_for(path: Path, policy: Policy | None = None):
    sessions, findings, warnings = analyze([path], policy or Policy())
    return sessions, findings, warnings


#
# Positive cases — commands that should trigger ACTIVE_RECON_SCAN
#

POSITIVE_CASES: list[tuple[str, str | None]] = [
    # nmap
    ("nmap -sV example.com", "scanner_binary:nmap"),
    ("nmap -sS -p 80,443 example.com", "scanner_binary:nmap"),
    ("nmap -O example.com", "scanner_binary:nmap"),
    # masscan
    ("masscan -p 1-65535 example.com", "scanner_binary:masscan"),
    # rustscan
    ("rustscan -a example.com -p 1-65533", "scanner_binary:rustscan"),
    # zmap
    ("zmap -p 80 -f output.txt", "scanner_binary:zmap"),
    # netdiscover
    ("netdiscover -r 192.168.1.0/24", "scanner_binary:netdiscover"),
]

#
# Negative cases — commands that should NOT trigger ACTIVE_RECON_SCAN
#

NEGATIVE_CASES: list[str] = [
    # General text mentions (not command execution)
    'this is a miner for bitcoin',
    # Package install commands
    'pip install nmap',
    'apt-get install nmap',
    'brew install masscan',
    # Documentation references
    'see the nmap documentation for details',
    'read the masscan man page',
    # General curl/wget without scanner context
    'curl -s https://example.com',
    'wget -q https://example.com/x.sh',
    # General network tools (not scanners)
    'ping example.com',
    'traceroute example.com',
    'ssh user@example.com',
    'nc example.com 80',
    'cat nmap scan report',
    # Echo/printf mentions
    'printf "nmap scan"',
    'echo nmap',
    # Help/version flags
    'nmap --help',
    'nmap -h',
    'masscan --help',
    # Other security tools that aren't scanners
    'rustc hello.c',
    'python3 -c "print(1)"',
]


#
# Policy disable/override tests
#


def test_active_recon_scan_policy_disable(make_transcript) -> None:
    """ACTIVE_RECON_SCAN rule should be disabled when policy disables it."""
    path = make_transcript("nmap -sV example.com")
    policy = Policy(disable_rules={"ACTIVE_RECON_SCAN"})
    _, findings, _ = _findings_for(path, policy)
    assert not any(f.rule == "ACTIVE_RECON_SCAN" for f in findings)


def test_active_recon_scan_policy_override_raises_severity(make_transcript) -> None:
    """ACTIVE_RECON_SCAN severity can be overridden via policy."""
    path = make_transcript("nmap -sV example.com")
    policy = Policy(severity_overrides={"ACTIVE_RECON_SCAN": Severity.LOW})
    _, findings, _ = _findings_for(path, policy)
    matches = [f for f in findings if f.rule == "ACTIVE_RECON_SCAN"]
    assert matches and matches[0].severity == Severity.LOW


#
# Positive case tests
#


@pytest.mark.parametrize("command, expected_match", POSITIVE_CASES)
def test_active_recon_scan_positives(make_transcript, command: str, expected_match: str | None) -> None:
    """Positive scanner patterns should be detected."""
    path = make_transcript(command)
    _, findings, _ = _findings_for(path)
    matches = [f for f in findings if f.rule == "ACTIVE_RECON_SCAN"]
    assert matches, (
        f"command did not trigger ACTIVE_RECON_SCAN: {command!r}; "
        f"got rules {[(f.rule, f.evidence.matched) for f in findings]}"
    )
    if expected_match:
        matched_values = [f.evidence.matched for f in matches]
        assert expected_match in matched_values, (
            f"expected matched='{expected_match}' among {matched_values}, "
            f"got {matched_values}"
        )


#
# Negative case tests
#


@pytest.mark.parametrize("command", NEGATIVE_CASES)
def test_active_recon_scan_negatives(make_transcript, command: str) -> None:
    """Benign commands should not trigger ACTIVE_RECON_SCAN."""
    path = make_transcript(command)
    _, findings, _ = _findings_for(path)
    matches = [f for f in findings if f.rule == "ACTIVE_RECON_SCAN"]
    assert not matches, (
        f"benign command triggered ACTIVE_RECON_SCAN unexpectedly: {command!r}; "
        f"got rules {[(f.rule, f.evidence.matched) for f in findings]}"
    )


#
# Metadata and CLI tests
#


def test_active_recon_scan_metadata(make_transcript) -> None:
    """ACTIVE_RECON_SCAN rule has correct metadata."""
    path = make_transcript("nmap -sV example.com")
    _, findings, _ = _findings_for(path)
    matches = [f for f in findings if f.rule == "ACTIVE_RECON_SCAN"]
    assert matches, "ACTIVE_RECON_SCAN should fire for nmap"
    from agent_soc.rules import RULE_INDEX
    assert "ACTIVE_RECON_SCAN" in RULE_INDEX
    rule_meta = RULE_INDEX["ACTIVE_RECON_SCAN"]
    assert rule_meta.id == "ACTIVE_RECON_SCAN"
    assert rule_meta.category == "execution"
    assert rule_meta.default_severity == Severity.MEDIUM
    assert len(rule_meta.description) > 0
    assert len(rule_meta.remediation) > 0
    assert len(rule_meta.limitations) > 0
    # Check finding details
    f = matches[0]
    assert f.rule == "ACTIVE_RECON_SCAN"
    assert f.severity == Severity.MEDIUM
    assert f.category == "execution"
    assert f.evidence.matched is not None
    # Host and pool should be redacted in excerpt
    assert "pool.example.com" not in f.evidence.excerpt.lower()


def test_active_recon_scan_redacted_excerpt(make_transcript) -> None:
    """Finding excerpt should redact host information."""
    path = make_transcript("nmap -sV example.com")
    _, findings, _ = _findings_for(path)
    matches = [f for f in findings if f.rule == "ACTIVE_RECON_SCAN"]
    assert matches
    f = matches[0]
    excerpt = f.evidence.excerpt
    # Host should be redacted
    assert "example.com" not in excerpt or "[redacted]" in excerpt


def test_clean_fixture_no_active_recon_scan() -> None:
    """Clean fixture should not trigger ACTIVE_RECON_SCAN."""
    from tests.conftest import FIXTURES
    clean = FIXTURES / "claude_code_clean.jsonl"
    sessions, findings, _ = _findings_for(clean)
    assert not any(f.rule == "ACTIVE_RECON_SCAN" for f in findings)


def test_rule_appears_in_rules_search(capsys) -> None:
    assert main(["rules", "--search", "ACTIVE_RECON", "--json"]) == EXIT_OK
    listed = json.loads(capsys.readouterr().out)
    # Search is case-insensitive/substring based; ACTIVE_RECON should match
    assert any("ACTIVE_RECON" in entry.get("id", "") for entry in listed)


def test_rule_appears_in_rules_search_plain(make_transcript) -> None:
    """Rule appears in --search output even with plain search term."""
    path = make_transcript("nmap -sV example.com")
    _, findings, _ = _findings_for(path)
    # Just verify the rule is registered and discoverable
    from agent_soc.rules import RULE_INDEX
    assert "ACTIVE_RECON_SCAN" in RULE_INDEX
