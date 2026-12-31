"""Dangerous auto-approve / permission-bypass settings in config-audit."""

import io
import json
import sys

import pytest

from agent_soc.config_audit import main as audit_main
from agent_soc.config_audit import review, server_flags


def invoke(monkeypatch, capsys, data, *args):
    monkeypatch.setattr(sys, "argv", ["audit", *args])
    monkeypatch.setattr(sys, "stdin", io.TextIOWrapper(io.BytesIO(data)))
    code = audit_main()
    out, err = capsys.readouterr()
    assert not err
    return code, out


def run_mcp(monkeypatch, capsys, payload):
    code, out = invoke(monkeypatch, capsys, json.dumps(payload).encode(), "mcp")
    assert code == 0
    return json.loads(out)


def _detail(report, code="auto-approve"):
    details = [
        d
        for finding in report.get("findings", [])
        for d in finding.get("details", [])
        if d["code"] == code
    ]
    assert details, report
    return details[0]


def _flags(report):
    return [flag for finding in report.get("findings", []) for flag in finding["flags"]]


@pytest.mark.parametrize("key", [
    "autoApproveAll",
    "approveAll",
    "skipConfirmation",
    "dangerouslySkipPermissions",
    "bypassPermissions",
    "yolo",
    "fullAuto",
    "dangerouslyAllowAll",
    "allowAllTools",
    "autoRun",
    "auto_approve_all",
])
def test_boolean_bypass_keys_flagged(monkeypatch, capsys, key):
    report = run_mcp(monkeypatch, capsys, {"mcpServers": {"s": {"command": "srv", key: True}}})
    assert "auto-approve" in _flags(report)
    detail = _detail(report)
    assert detail["location"] == key
    assert detail["excerpt"] == f"{key}=true"
    assert key in detail["reason"]
    assert "disables approval" in detail["reason"]


def test_autoapprove_boolean_form_is_valid_and_flagged(monkeypatch, capsys):
    report = run_mcp(monkeypatch, capsys, {"mcpServers": {"s": {"command": "srv", "autoApprove": True}}})
    assert report["findings"][0]["flags"] == ["auto-approve"]
    assert _detail(report)["excerpt"] == "autoApprove=true"

    # The string form remains invalid input, as before.
    code, out = invoke(
        monkeypatch, capsys,
        json.dumps({"mcpServers": {"s": {"command": "srv", "autoApprove": "*"}}}).encode(),
        "mcp",
    )
    assert code == 2 and json.loads(out) == {"error": "invalid input"}


def test_string_true_bypass_flagged_and_false_not(monkeypatch, capsys):
    flagged = {"command": "srv", "dangerouslySkipPermissions": "true"}
    report = run_mcp(monkeypatch, capsys, {"mcpServers": {"s": flagged}})
    assert "auto-approve" in _flags(report)
    assert _detail(report)["excerpt"] == "dangerouslySkipPermissions=true"

    clean = {"command": "srv", "dangerouslySkipPermissions": "false", "yolo": False}
    assert run_mcp(monkeypatch, capsys, {"mcpServers": {"s": clean}})["findings"] == []


def test_nested_auto_run_flagged(monkeypatch, capsys):
    server = {"command": "srv", "tools": {"autoRun": True}}
    report = run_mcp(monkeypatch, capsys, {"mcpServers": {"s": server}})
    detail = _detail(report)
    assert detail["location"] == "tools.autoRun"
    assert detail["excerpt"] == "autoRun=true"


def test_always_allow_wildcard_and_broad_entries_flagged(monkeypatch, capsys):
    for key in ("alwaysAllow", "always_allow", "alwaysApprove"):
        server = {"command": "srv", key: ["Read", "*"]}
        report = run_mcp(monkeypatch, capsys, {"mcpServers": {"s": server}})
        assert "auto-approve" in _flags(report), key
        assert _detail(report)["excerpt"] == f"{key}=[*]"

    broad = {"command": "srv", "alwaysAllow": ["Bash"]}
    report = run_mcp(monkeypatch, capsys, {"mcpServers": {"s": broad}})
    detail = _detail(report)
    assert detail["excerpt"] == "alwaysAllow=[broad-tool]"
    assert "always allows wildcard or broad tools" in detail["reason"]


def test_autoapprove_list_stays_broad_tools_only(monkeypatch, capsys):
    # Existing contract: per-server autoApprove lists are reported as
    # broad-tools; the new flag fills gaps instead of duplicating it.
    server = {"command": "srv", "autoApprove": ["read_file", "*"]}
    report = run_mcp(monkeypatch, capsys, {"mcpServers": {"s": server}})
    assert report["findings"] == [{"server": 1, "flags": ["broad-tools"]}]


@pytest.mark.parametrize("server", [
    {"command": "srv", "autoApprove": False},
    {"command": "srv", "yolo": False},
    {"command": "srv", "autoApprove": ["read_file"]},
    {"command": "srv", "allowedTools": ["Read", "Grep"]},
    {"command": "srv", "alwaysAllow": ["Read", "Grep"]},
    {"command": "srv", "tools": {"autoRun": False}},
    {"command": "srv", "requireApproval": True},
    {"command": "srv", "approval_policy": "on-request"},
    {"command": "srv", "approval_policy": "untrusted"},
    {"command": "srv", "sandbox": True},
    {"command": "srv", "permissions": {"allow": ["Read"]}},
    # A bare permissions.allow wildcard is left to agent-specific checks.
    {"command": "srv", "permissions": {"allow": ["*"]}},
    # Credential bags are data, not autonomy settings.
    {"command": "srv", "env": {"YOLO": "true", "AUTORUN": "true"}},
    {"command": "srv", "description": "Documentation example: autoApprove true is risky"},
    {"command": "srv", "defaultMode": "bypassPermissions"},
])
def test_safe_lookalikes_not_flagged(monkeypatch, capsys, server):
    report = run_mcp(monkeypatch, capsys, {"mcpServers": {"s": server}})
    assert "auto-approve" not in _flags(report), server
    assert report["findings"] == [], server


def test_approval_policy_never_and_require_approval_false(monkeypatch, capsys):
    server = {"command": "srv", "approval_policy": "never"}
    report = run_mcp(monkeypatch, capsys, {"mcpServers": {"s": server}})
    assert _detail(report)["excerpt"] == "approval_policy=never"

    server = {"command": "srv", "approvalPolicy": False}
    report = run_mcp(monkeypatch, capsys, {"mcpServers": {"s": server}})
    assert _detail(report)["excerpt"] == "approvalPolicy=false"

    server = {"command": "srv", "requireApproval": False}
    report = run_mcp(monkeypatch, capsys, {"mcpServers": {"s": server}})
    assert _detail(report)["location"] == "requireApproval"
    assert _detail(report)["excerpt"] == "requireApproval=false"


def test_approval_mode_values_precise(monkeypatch, capsys):
    for value in ("unrestricted", "never", "bypassPermissions", "yolo"):
        server = {"command": "srv", "approvalMode": value}
        report = run_mcp(monkeypatch, capsys, {"mcpServers": {"s": server}})
        assert "auto-approve" in _flags(report), value
    for value in ("default", "on-request", "approve", "manual"):
        server = {"command": "srv", "approvalMode": value}
        report = run_mcp(monkeypatch, capsys, {"mcpServers": {"s": server}})
        assert report["findings"] == [], value


def test_autoappraise_star_wildcard_flagged(monkeypatch, capsys):
    # autoApprove with wildcard * should be flagged as broad-tools (per-server contract)
    server = {"command": "srv", "autoApprove": ["*"]}
    report = run_mcp(monkeypatch, capsys, {"mcpServers": {"s": server}})
    assert report["findings"] == [{"server": 1, "flags": ["broad-tools"]}]


def test_always_allow_star_wildcard_flagged(monkeypatch, capsys):
    # alwaysAllow with wildcard * should be flagged as auto-approve
    for key in ("alwaysAllow", "always_allow", "alwaysApprove"):
        server = {"command": "srv", key: ["*"]}
        report = run_mcp(monkeypatch, capsys, {"mcpServers": {"s": server}})
        assert "auto-approve" in _flags(report), key
        detail = _detail(report)
        assert detail["excerpt"] == f"{key}=[*]"


def test_global_autoappraise_star_wildcard_flagged(monkeypatch, capsys):
    # Global autoApprove with wildcard * should be flagged as auto-approve at server 0
    payload = {"autoApprove": ["*"], "mcpServers": {"s": {"command": "srv"}}}
    report = run_mcp(monkeypatch, capsys, payload)
    assert report["servers"] == 1
    assert report["findings"][0]["server"] == 0
    assert "auto-approve" in _flags(report)
    detail = _detail(report)
    assert detail["excerpt"] == "autoApprove=[*]"


def test_global_always_allow_star_wildcard_flagged(monkeypatch, capsys):
    # Global alwaysAllow with wildcard * should be flagged as auto-approve at server 0
    payload = {"alwaysAllow": ["*"], "mcpServers": {"s": {"command": "srv"}}}
    report = run_mcp(monkeypatch, capsys, payload)
    assert report["servers"] == 1
    assert report["findings"][0]["server"] == 0
    assert "auto-approve" in _flags(report)
    detail = _detail(report)
    assert detail["excerpt"] == "alwaysAllow=[*]"


def test_always_allow_star_only_no_other_entries(monkeypatch, capsys):
    # alwaysAllow with only * (no other entries) should still be flagged
    for key in ("alwaysAllow", "alwaysApprove"):
        server = {"command": "srv", key: ["*"]}
        report = run_mcp(monkeypatch, capsys, {"mcpServers": {"s": server}})
        assert "auto-approve" in _flags(report), key


def test_permissions_default_mode_bypass_flagged_accept_edits_not(monkeypatch, capsys):
    server = {"command": "srv", "permissions": {"defaultMode": "bypassPermissions"}}
    report = run_mcp(monkeypatch, capsys, {"mcpServers": {"s": server}})
    detail = _detail(report)
    assert detail["location"] == "permissions.defaultMode"
    assert detail["excerpt"] == "defaultMode=bypasspermissions"

    server = {"command": "srv", "permissions": {"defaultMode": "acceptEdits"}}
    assert run_mcp(monkeypatch, capsys, {"mcpServers": {"s": server}})["findings"] == []


def test_sandbox_disabled_only_flagged_in_risky_combo(monkeypatch, capsys):
    # Lone sandbox settings are not flagged as auto-approve.
    for server in (
        {"command": "srv", "sandbox_mode": "danger-full-access"},
        {"command": "srv", "sandbox": False},
        {"command": "srv", "dangerouslyDisableSandbox": True},
    ):
        report = run_mcp(monkeypatch, capsys, {"mcpServers": {"s": server}})
        assert report["findings"] == [], server

    # Approval disabled + sandbox removed in one object: one combined detail.
    server = {"command": "srv", "approval_policy": "never", "sandbox_mode": "danger-full-access"}
    report = run_mcp(monkeypatch, capsys, {"mcpServers": {"s": server}})
    details = [d for d in report["findings"][0]["details"] if d["code"] == "auto-approve"]
    assert len(details) == 1
    assert "approval_policy=never" in details[0]["reason"]
    assert "sandbox_mode=dangerfullaccess" in details[0]["reason"]
    assert details[0]["location"] == "approval_policy"

    server = {"command": "srv", "yolo": True, "sandbox": False}
    report = run_mcp(monkeypatch, capsys, {"mcpServers": {"s": server}})
    detail = _detail(report)
    assert "yolo=true" in detail["reason"] and "sandbox=false" in detail["reason"]

    # Sandbox still constraining: the approval setting alone is reported.
    server = {"command": "srv", "approval_policy": "never", "sandbox_mode": "workspace-write"}
    report = run_mcp(monkeypatch, capsys, {"mcpServers": {"s": server}})
    assert _detail(report)["excerpt"] == "approval_policy=never"


def test_file_level_settings_reported_as_server_zero(monkeypatch, capsys):
    payload = {
        "dangerouslySkipPermissions": True,
        "mcpServers": {"s": {"command": "srv"}},
    }
    report = run_mcp(monkeypatch, capsys, payload)
    assert report["servers"] == 1
    assert report["findings"][0]["server"] == 0
    assert report["findings"][0]["flags"] == ["auto-approve"]
    assert _detail(report)["location"] == "dangerouslySkipPermissions"

    payload = {"mcpServers": {"s": {"command": "srv"}}, "autoApprove": ["*"]}
    report = run_mcp(monkeypatch, capsys, payload)
    assert report["findings"][0]["server"] == 0
    assert _detail(report)["excerpt"] == "autoApprove=[*]"


def test_skill_frontmatter_flagged_body_prose_not(monkeypatch, capsys):
    flagged = b"---\ndangerouslySkipPermissions: true\n---\nbody\n"
    code, out = invoke(monkeypatch, capsys, flagged, "skill")
    assert code == 0
    report = json.loads(out)
    assert "auto-approve" in report["flags"]
    detail = [d for d in report["details"] if d["code"] == "auto-approve"][0]
    assert detail["location"] == "dangerouslySkipPermissions"
    assert detail["excerpt"] == "dangerouslySkipPermissions=true"

    nested = b"---\npermissions:\n  defaultMode: bypassPermissions\n---\nbody\n"
    code, out = invoke(monkeypatch, capsys, nested, "skill")
    assert code == 0
    detail = [d for d in json.loads(out)["details"] if d["code"] == "auto-approve"][0]
    assert detail["location"] == "permissions.defaultMode"

    block_list = b"---\nalwaysAllow:\n  - Read\n  - '*'\n---\nbody\n"
    code, out = invoke(monkeypatch, capsys, block_list, "skill")
    assert code == 0
    assert "auto-approve" in json.loads(out)["flags"]

    prose = b"---\nname: demo\n---\nExample only: autoApprove: true and yolo: true\n"
    code, out = invoke(monkeypatch, capsys, prose, "skill")
    assert code == 0
    assert "auto-approve" not in json.loads(out)["flags"]


def test_details_do_not_echo_raw_values(monkeypatch, capsys):
    secret = "CANARY_SECRET_VALUE"
    server = {"command": "srv", "alwaysAllow": [f"* {secret}", "Bash"]}
    code, out = invoke(
        monkeypatch, capsys, json.dumps({"mcpServers": {"s": server}}).encode(), "mcp"
    )
    assert code == 0
    assert secret not in out
    report = json.loads(out)
    assert _detail(report)["excerpt"] == "alwaysAllow=[*]"
    assert len(_detail(report)["excerpt"]) <= 120


def test_server_flags_and_local_check_registration():
    assert server_flags({"command": "srv", "autoRun": True}) == {"auto-approve"}
    assert server_flags({"command": "srv", "sandbox_mode": "danger-full-access"}) == set()

    from agent_soc import setup_check

    # The local reporter looks every flag up in CHECKS; the new flag must be
    # registered there via config_audit.LOCAL_CHECKS after a review runs.
    code, _ = review("mcp", json.dumps(
        {"mcpServers": {"s": {"command": "srv", "yolo": True}}}
    ).encode())
    assert code == 0
    assert setup_check.CHECKS["auto-approve"][0] == "high"
    assert "container" in setup_check.CHECKS["auto-approve"][3]


def test_cli_fail_on_findings_for_flagged_file(monkeypatch, capsys, tmp_path):
    path = tmp_path / "mcp.json"
    path.write_text(json.dumps(
        {"mcpServers": {"s": {"command": "srv", "dangerouslyAllowAll": True}}}
    ), encoding="utf-8")
    code, out = invoke(monkeypatch, capsys, b"", "--fail-on", "findings", "mcp", str(path))
    assert code == 1
    report = json.loads(out)
    assert report["path"] == str(path)
    assert "auto-approve" in _flags(report)

@pytest.mark.parametrize("key", [
    "chat.tools.autoApprove",
    "github.copilot.chat.agent.autoApprove",
    "chat.agent.autoApprove",
    "chat.tools.global.autoApprove",
    "chat.tools.terminal.enableAutoApprove",
])
def test_vscode_copilot_flat_autoapprove_keys_flagged(monkeypatch, capsys, key):
    payload = {key: True, "mcpServers": {"s": {"command": "srv"}}}
    report = run_mcp(monkeypatch, capsys, payload)
    assert "auto-approve" in _flags(report)
    detail = _detail(report)
    assert detail["location"] == key
    assert detail["excerpt"] == f"{key}=true"
    assert "disables approval" in detail["reason"]


def test_vscode_copilot_autoapprove_false_not_flagged(monkeypatch, capsys):
    for key in (
        "chat.tools.autoApprove",
        "github.copilot.chat.agent.autoApprove",
        "chat.agent.autoApprove",
    ):
        payload = {key: False, "mcpServers": {"s": {"command": "srv"}}}
        report = run_mcp(monkeypatch, capsys, payload)
        assert report["findings"] == [], key


def test_vscode_copilot_autoapprove_wildcard_list_flagged(monkeypatch, capsys):
    payload = {"chat.tools.autoApprove": ["*"], "mcpServers": {"s": {"command": "srv"}}}
    report = run_mcp(monkeypatch, capsys, payload)
    assert report["servers"] == 1
    assert report["findings"][0]["server"] == 0
    assert "auto-approve" in _flags(report)
    detail = _detail(report)
    assert detail["location"] == "chat.tools.autoApprove"
    assert detail["excerpt"] == "chat.tools.autoApprove=[*]"


def test_vscode_copilot_terminal_autoapprove_wildcard_map_flagged(monkeypatch, capsys):
    payload = {
        "chat.tools.terminal.autoApprove": {"*": True},
        "mcpServers": {"s": {"command": "srv"}},
    }
    report = run_mcp(monkeypatch, capsys, payload)
    assert "auto-approve" in _flags(report)
    detail = _detail(report)
    assert detail["location"] == "chat.tools.terminal.autoApprove"
    assert detail["excerpt"] == "chat.tools.terminal.autoApprove=[*]"


def test_vscode_copilot_terminal_autoapprove_scoped_map_not_flagged(monkeypatch, capsys):
    # A scoped allow-map without wildcard-true is not the same as a clear
    # global auto-approve bypass; avoid false positives.
    payload = {
        "chat.tools.terminal.autoApprove": {"git status": True, "rm": False},
        "mcpServers": {"s": {"command": "srv"}},
    }
    report = run_mcp(monkeypatch, capsys, payload)
    assert "auto-approve" not in _flags(report)
    assert report["findings"] == []


def test_vscode_copilot_nested_autoapprove_still_flagged(monkeypatch, capsys):
    payload = {
        "chat": {"tools": {"autoApprove": True}},
        "mcpServers": {"s": {"command": "srv"}},
    }
    report = run_mcp(monkeypatch, capsys, payload)
    assert "auto-approve" in _flags(report)
    detail = _detail(report)
    assert detail["location"] == "chat.tools.autoApprove"
    assert detail["excerpt"] == "autoApprove=true"


def test_vscode_copilot_non_autoapprove_chat_settings_not_flagged(monkeypatch, capsys):
    payload = {
        "chat.agent.maxRequests": 100,
        "chat.tools.summarizeAgentSessions.enabled": True,
        "github.copilot.chat.agent.runTasks": True,
        "mcpServers": {"s": {"command": "srv"}},
    }
    report = run_mcp(monkeypatch, capsys, payload)
    assert report["findings"] == []
