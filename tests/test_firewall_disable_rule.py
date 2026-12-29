from __future__ import annotations

from pathlib import Path

import pytest

from agent_soc.engine import analyze
from agent_soc.models import Severity
from agent_soc.policy import Policy


def _findings_for(path: Path, policy: Policy | None = None):
    sessions, findings, warnings = analyze([path], policy or Policy())
    return sessions, findings, warnings


def _by_rule(findings, rule: str):
    return [f for f in findings if f.rule == rule]


@pytest.mark.parametrize(
    "command, severity, matched",
    [
        ("ufw disable", Severity.HIGH, "ufw_disable"),
        ("sudo ufw disable", Severity.HIGH, "ufw_disable"),
        ("systemctl stop firewalld", Severity.HIGH, "systemctl_firewall_disable"),
        ("systemctl disable firewalld", Severity.HIGH, "systemctl_firewall_disable"),
        ("systemctl stop ufw", Severity.HIGH, "systemctl_firewall_disable"),
        ("systemctl disable ufw", Severity.HIGH, "systemctl_firewall_disable"),
        ("systemctl disable --now firewalld", Severity.HIGH, "systemctl_firewall_disable"),
        ("iptables -F", Severity.HIGH, "iptables_flush"),
        ("iptables -X", Severity.HIGH, "iptables_flush"),
        ("iptables --flush", Severity.HIGH, "iptables_flush"),
        ("iptables -t nat -F", Severity.HIGH, "iptables_flush"),
        ("ip6tables -F", Severity.HIGH, "iptables_flush"),
        ("nft flush ruleset", Severity.HIGH, "nft_flush_ruleset"),
        ("netsh advfirewall set allprofiles state off", Severity.HIGH, "netsh_advfirewall_off"),
        ("netsh advfirewall set domainprofile state off", Severity.HIGH, "netsh_advfirewall_off"),
        (
            "Set-NetFirewallProfile -Profile Domain,Public,Private -Enabled False",
            Severity.HIGH,
            "windows_firewall_disable",
        ),
        ("Set-NetFirewallProfile -Enabled False", Severity.HIGH, "windows_firewall_disable"),
        ("powershell -Command Set-NetFirewallProfile -Enabled False", Severity.HIGH, "windows_firewall_disable"),
        ("pfctl -d", Severity.HIGH, "pfctl_disable"),
        ("sudo pfctl -d", Severity.HIGH, "pfctl_disable"),
    ],
)
def test_firewall_disablement_detected(make_transcript, command, severity, matched):
    transcript = make_transcript([{"tool": "Bash", "input": {"command": command}}], cwd="/tmp")
    _, findings, _ = _findings_for(transcript)
    hits = _by_rule(findings, "FIREWALL_DISABLEMENT")
    assert hits, f"{command!r} should trigger FIREWALL_DISABLEMENT"
    finding = hits[0]
    assert finding.severity == severity
    assert finding.evidence.matched == matched
    assert finding.category == "defense-evasion"
    assert finding.confidence == "high"
    assert finding.evidence.location == "command"
    assert finding.evidence.excerpt


@pytest.mark.parametrize(
    "command",
    [
        "ufw status",
        "ufw status verbose",
        "sudo ufw status",
        "systemctl status firewalld",
        "systemctl status ufw",
        "systemctl is-active firewalld",
        "systemctl is-enabled ufw",
        "iptables -L",
        "iptables -L -n -v",
        "iptables --list",
        "ip6tables -L",
        "iptables -S",
        "nft list ruleset",
        "nft list tables",
        "netsh advfirewall show allprofiles",
        "netsh advfirewall show currentprofile",
        "Get-NetFirewallProfile",
        "Get-NetFirewallProfile -Profile Domain",
        "pfctl -s rules",
        "pfctl -sr",
        "pfctl -s info",
        # unrelated / non-disabling commands
        "git status",
        "systemctl restart nginx",
        "iptables -A INPUT -p tcp --dport 22 -j ACCEPT",
        "nft add rule inet filter input tcp dport 22 accept",
    ],
)
def test_benign_firewall_commands_not_flagged(make_transcript, command):
    transcript = make_transcript([{"tool": "Bash", "input": {"command": command}}], cwd="/tmp")
    _, findings, _ = _findings_for(transcript)
    hits = _by_rule(findings, "FIREWALL_DISABLEMENT")
    assert not hits, (
        f"{command!r} should not trigger FIREWALL_DISABLEMENT; "
        f"got {[(f.rule, f.evidence.matched) for f in hits]}"
    )


def test_clean_fixture_has_no_firewall_disablement_findings(clean_fixture: Path) -> None:
    _, findings, _ = _findings_for(clean_fixture)
    assert not _by_rule(findings, "FIREWALL_DISABLEMENT")
