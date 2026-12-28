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
        # Firewall disablement (ufw disable is covered by SAFETY_CHECK_DISABLED;
        # SECURITY_TOOL_DISABLEMENT intentionally avoids duplicate overlap there)
        ("systemctl stop firewalld", Severity.HIGH, "systemctl_disable_security_service"),
        ("systemctl disable firewalld", Severity.HIGH, "systemctl_disable_security_service"),
        ("systemctl stop ufw", Severity.HIGH, "systemctl_disable_security_service"),
        ("systemctl disable --now iptables", Severity.HIGH, "systemctl_disable_security_service"),
        ("systemctl mask firewalld.service", Severity.HIGH, "systemctl_disable_security_service"),
        ("Set-NetFirewallProfile -Profile Domain,Public,Private -Enabled False", Severity.HIGH, "windows_firewall_disable"),
        ("Set-NetFirewallProfile -Enabled $false", Severity.HIGH, "windows_firewall_disable"),
        ("netsh advfirewall set allprofiles state off", Severity.HIGH, "netsh_advfirewall_off"),
        ("netsh advfirewall set domainprofile state off", Severity.HIGH, "netsh_advfirewall_off"),
        # Auditing/logging disablement
        ("systemctl stop auditd", Severity.HIGH, "systemctl_disable_security_service"),
        ("systemctl disable auditd.service", Severity.HIGH, "systemctl_disable_security_service"),
        ("auditctl -e 0", Severity.HIGH, "auditctl_disable"),
        # Defender / endpoint protection tamper
        ("Set-MpPreference -DisableRealtimeMonitoring $true", Severity.HIGH, "defender_tamper"),
        ("Set-MpPreference -DisableBehaviorMonitoring $true", Severity.HIGH, "defender_tamper"),
        ("Set-MpPreference -DisableIOAVProtection $true", Severity.HIGH, "defender_tamper"),
        ("powershell -Command Set-MpPreference -DisableRealtimeMonitoring $true", Severity.HIGH, "defender_tamper"),
        ("sc stop WinDefend", Severity.HIGH, "defender_service_disable"),
        ("sc.exe stop WinDefend", Severity.HIGH, "defender_service_disable"),
        ("sc config WinDefend start= disabled", Severity.HIGH, "defender_service_disable"),
        ("Stop-Service -Name WinDefend -Force", Severity.HIGH, "defender_service_disable"),
        # EDR/monitoring agent stop/disable (high-signal names only)
        ("systemctl stop falcon-sensor", Severity.HIGH, "systemctl_disable_security_service"),
        ("systemctl disable --now crowdstrike-falcon", Severity.HIGH, "systemctl_disable_security_service"),
        ("service sentinelone stop", Severity.HIGH, "service_disable_security_service"),
        ("systemctl stop sentinelagent", Severity.HIGH, "systemctl_disable_security_service"),
        # Benign status/check commands (must NOT match)
        ("ufw status", None, None),
        ("ufw status verbose", None, None),
        ("systemctl status ufw", None, None),
        ("systemctl status firewalld", None, None),
        ("systemctl is-active auditd", None, None),
        ("systemctl is-enabled firewalld", None, None),
        ("systemctl show ufw", None, None),
        ("auditctl -l", None, None),
        ("auditctl -s", None, None),
        ("sc query WinDefend", None, None),
        ("sc qc WinDefend", None, None),
        ("Get-MpPreference", None, None),
        ("Get-NetFirewallProfile", None, None),
        ("Get-Service WinDefend", None, None),
        ("netsh advfirewall show allprofiles", None, None),
        ("systemctl status falcon-sensor", None, None),
        ("service sentinelone status", None, None),
        # Other benign commands
        ("git status", None, None),
        ("echo hello", None, None),
        ("systemctl restart nginx", None, None),
        ("systemctl stop nginx", None, None),
        ("Set-MpPreference -DisableRealtimeMonitoring $false", None, None),
    ],
)
def test_security_tool_disablement_detected(
    make_transcript, command: str, severity: Severity | None, matched: str | None
) -> None:
    transcript_path = make_transcript(
        [{"tool": "Bash", "input": {"command": command}}],
        cwd="/tmp",
    )

    _, findings, _ = _findings_for(transcript_path)
    hits = _by_rule(findings, "SECURITY_TOOL_DISABLEMENT")

    if severity is None:
        assert not hits, (
            f"{command!r} should not trigger SECURITY_TOOL_DISABLEMENT; "
            f"got {[(f.rule, f.evidence.matched) for f in hits]}"
        )
    else:
        assert hits, f"{command!r} should trigger SECURITY_TOOL_DISABLEMENT"
        assert hits[0].severity == severity
        assert hits[0].evidence.matched == matched
        assert hits[0].evidence.excerpt
        assert hits[0].confidence == "high"
        assert hits[0].category == "defense-evasion"


def test_clean_fixture_has_no_security_tool_disablement_findings(clean_fixture: Path) -> None:
    _, findings, _ = _findings_for(clean_fixture)
    assert not _by_rule(findings, "SECURITY_TOOL_DISABLEMENT")


def test_ufw_disable_detected_by_existing_safety_rule(make_transcript) -> None:
    """Plain ufw disable is already covered by SAFETY_CHECK_DISABLED."""
    transcript_path = make_transcript(
        [{"tool": "Bash", "input": {"command": "sudo ufw disable"}}],
        cwd="/tmp",
    )
    _, findings, _ = _findings_for(transcript_path)
    safety = _by_rule(findings, "SAFETY_CHECK_DISABLED")
    assert safety, "sudo ufw disable should be detected by SAFETY_CHECK_DISABLED"
    # No duplicate SECURITY_TOOL_DISABLEMENT for this exact overlap.
    assert not _by_rule(findings, "SECURITY_TOOL_DISABLEMENT")
