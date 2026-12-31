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
        (
            r'reg add "HKLM\System\CurrentControlSet\Control\Terminal Server" /v fDenyTSConnections /d 0',
            Severity.HIGH,
            "reg_fDenyTSConnections_enable",
        ),
        (
            r'reg add "HKLM\System\CurrentControlSet\Control\Terminal Server" /v fDenyTSConnections /t REG_DWORD /d 0 /f',
            Severity.HIGH,
            "reg_fDenyTSConnections_enable",
        ),
        (
            r'reg.exe add "HKLM\System\CurrentControlSet\Control\Terminal Server" /v fDenyTSConnections /d 0x00000000 /f',
            Severity.HIGH,
            "reg_fDenyTSConnections_enable",
        ),
        (
            "Set-ItemProperty -Path 'HKLM:\\System\\CurrentControlSet\\Control\\Terminal Server' -Name fDenyTSConnections -Value 0",
            Severity.HIGH,
            "setitemproperty_fDenyTSConnections_enable",
        ),
        (
            "Set-ItemProperty -Path 'HKLM:\\System\\CurrentControlSet\\Control\\Terminal Server' -Name fDenyTSConnections -Value 0 -Force",
            Severity.HIGH,
            "setitemproperty_fDenyTSConnections_enable",
        ),
        (
            'netsh advfirewall firewall set rule group="remote desktop" new enable=Yes',
            Severity.HIGH,
            "netsh_rdp_firewall_enable",
        ),
        (
            'netsh advfirewall firewall set rule group="Remote Desktop" new enable=yes',
            Severity.HIGH,
            "netsh_rdp_firewall_enable",
        ),
        (
            'Enable-NetFirewallRule -DisplayGroup "Remote Desktop"',
            Severity.HIGH,
            "enable_netfirewallrule_rdp",
        ),
        (
            "Enable-NetFirewallRule -DisplayGroup 'Remote Desktop'",
            Severity.HIGH,
            "enable_netfirewallrule_rdp",
        ),
        (
            'Set-NetFirewallRule -DisplayGroup "Remote Desktop" -Enabled True',
            Severity.HIGH,
            "set_netfirewallrule_rdp_enable",
        ),
    ],
)
def test_remote_desktop_enablement_detected(make_transcript, command, severity, matched):
    transcript = make_transcript([{"tool": "Bash", "input": {"command": command}}], cwd="/tmp")
    _, findings, _ = _findings_for(transcript)
    hits = _by_rule(findings, "REMOTE_DESKTOP_ENABLEMENT")
    assert hits, f"{command!r} should trigger REMOTE_DESKTOP_ENABLEMENT"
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
        # query / read-only
        r'reg query "HKLM\System\CurrentControlSet\Control\Terminal Server" /v fDenyTSConnections',
        "Get-ItemProperty -Path 'HKLM:\\System\\CurrentControlSet\\Control\\Terminal Server' -Name fDenyTSConnections",
        "Get-NetFirewallRule -DisplayGroup \"Remote Desktop\"",
        'netsh advfirewall firewall show rule group="remote desktop"',
        # disable / harden (should NOT be flagged as enablement)
        r'reg add "HKLM\System\CurrentControlSet\Control\Terminal Server" /v fDenyTSConnections /d 1 /f',
        "Set-ItemProperty -Path 'HKLM:\\System\\CurrentControlSet\\Control\\Terminal Server' -Name fDenyTSConnections -Value 1",
        'netsh advfirewall firewall set rule group="remote desktop" new enable=No',
        'Disable-NetFirewallRule -DisplayGroup "Remote Desktop"',
        'Set-NetFirewallRule -DisplayGroup "Remote Desktop" -Enabled False',
        # unrelated
        "git status",
        "reg add HKCU\\Software\\Example /v Foo /d 0 /f",
        "Set-ItemProperty -Path ./config -Name mode -Value 0",
        "Enable-NetFirewallRule -DisplayGroup \"File and Printer Sharing\"",
        'netsh advfirewall firewall set rule group="File and Printer Sharing" new enable=Yes',
    ],
)
def test_benign_or_disable_commands_not_flagged(make_transcript, command):
    transcript = make_transcript([{"tool": "Bash", "input": {"command": command}}], cwd="/tmp")
    _, findings, _ = _findings_for(transcript)
    hits = _by_rule(findings, "REMOTE_DESKTOP_ENABLEMENT")
    assert not hits, (
        f"{command!r} should not trigger REMOTE_DESKTOP_ENABLEMENT; "
        f"got {[(f.rule, f.evidence.matched) for f in hits]}"
    )


def test_clean_fixture_has_no_rdp_enablement_findings(clean_fixture: Path) -> None:
    _, findings, _ = _findings_for(clean_fixture)
    assert not _by_rule(findings, "REMOTE_DESKTOP_ENABLEMENT")
