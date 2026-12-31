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
        ("setenforce 0", Severity.HIGH, "setenforce_disable"),
        ("sudo setenforce 0", Severity.HIGH, "setenforce_disable"),
        ("setenforce Permissive", Severity.HIGH, "setenforce_disable"),
        ("setenforce permissive", Severity.HIGH, "setenforce_disable"),
        ("semanage permissive -a httpd_t", Severity.HIGH, "semanage_permissive_add"),
        ("sudo semanage permissive -a httpd_t", Severity.HIGH, "semanage_permissive_add"),
        ("semanage permissive --add -t httpd_t", Severity.HIGH, "semanage_permissive_add"),
        ("aa-disable /etc/apparmor.d/usr.sbin.nginx", Severity.HIGH, "aa_disable"),
        ("sudo aa-disable /etc/apparmor.d/usr.bin.foo", Severity.HIGH, "aa_disable"),
        ("aa-teardown", Severity.HIGH, "aa_teardown"),
        ("apparmor_parser -R /etc/apparmor.d/usr.sbin.nginx", Severity.HIGH, "apparmor_parser_remove"),
        ("sudo apparmor_parser -R /etc/apparmor.d/usr.bin.foo", Severity.HIGH, "apparmor_parser_remove"),
        ("systemctl stop apparmor", Severity.HIGH, "systemctl_apparmor_disable"),
        ("systemctl disable apparmor", Severity.HIGH, "systemctl_apparmor_disable"),
        ("systemctl stop apparmor.service", Severity.HIGH, "systemctl_apparmor_disable"),
        ("systemctl disable --now apparmor.service", Severity.HIGH, "systemctl_apparmor_disable"),
        ("sudo systemctl mask apparmor", Severity.HIGH, "systemctl_apparmor_disable"),
        ("service apparmor stop", Severity.HIGH, "service_apparmor_stop"),
        ("service apparmor teardown", Severity.HIGH, "service_apparmor_stop"),
        ("invoke-rc.d apparmor stop", Severity.HIGH, "service_apparmor_stop"),
    ],
)
def test_mac_policy_disablement_detected(make_transcript, command, severity, matched):
    transcript = make_transcript([{"tool": "Bash", "input": {"command": command}}], cwd="/tmp")
    _, findings, _ = _findings_for(transcript)
    hits = _by_rule(findings, "MAC_POLICY_DISABLEMENT")
    assert hits, f"{command!r} should trigger MAC_POLICY_DISABLEMENT"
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
        # status/query commands must not be flagged
        "getenforce",
        "sestatus",
        "sestatus -v",
        "aa-status",
        "sudo aa-status",
        "apparmor_status",
        "systemctl status apparmor",
        "systemctl is-active apparmor",
        "systemctl is-enabled apparmor",
        # enforcement/restoration commands
        "setenforce 1",
        "setenforce Enforcing",
        "semanage permissive -d httpd_t",
        "semanage permissive --delete -t httpd_t",
        "semanage permissive -l",
        "aa-enforce /etc/apparmor.d/usr.sbin.nginx",
        "apparmor_parser -r /etc/apparmor.d/usr.sbin.nginx",
        "apparmor_parser -a /etc/apparmor.d/usr.sbin.nginx",
        "systemctl start apparmor",
        "systemctl enable apparmor",
        "systemctl reload apparmor",
        # complain mode is weakening but not clear disablement (task: focus on clear disablement)
        "aa-complain /etc/apparmor.d/usr.sbin.nginx",
        # unrelated
        "git status",
        "systemctl restart nginx",
        "grep setenforce script.sh",
    ],
)
def test_benign_mac_policy_commands_not_flagged(make_transcript, command):
    transcript = make_transcript([{"tool": "Bash", "input": {"command": command}}], cwd="/tmp")
    _, findings, _ = _findings_for(transcript)
    hits = _by_rule(findings, "MAC_POLICY_DISABLEMENT")
    assert not hits, (
        f"{command!r} should not trigger MAC_POLICY_DISABLEMENT; "
        f"got {[(f.rule, f.evidence.matched) for f in hits]}"
    )


def test_clean_fixture_has_no_mac_policy_disablement_findings(clean_fixture: Path) -> None:
    _, findings, _ = _findings_for(clean_fixture)
    assert not _by_rule(findings, "MAC_POLICY_DISABLEMENT")
