from __future__ import annotations

import json
from pathlib import Path

from agent_soc.mcp_server import call_tool, handle_message


def _call(msg_id: int | str, method: str, params: dict | None = None) -> dict:
    return {"jsonrpc": "2.0", "id": msg_id, "method": method, "params": params or {}}


def _payload(result: dict) -> dict:
    assert result["isError"] is False
    return json.loads(result["content"][0]["text"])


def test_tools_list_includes_check_tool_call() -> None:
    resp = handle_message(_call(1, "tools/list"))
    tools = {tool["name"]: tool for tool in resp["result"]["tools"]}
    assert "check_tool_call" in tools
    schema = tools["check_tool_call"]["inputSchema"]
    assert schema["type"] == "object"
    assert set(schema["required"]) == {"tool_name", "tool_input"}
    props = schema["properties"]
    assert props["tool_input"]["type"] == "object"
    assert props["no_config"]["type"] == "boolean"
    assert "policy_preset" in props
    assert "config" in props
    assert "min_severity" in props


def test_check_tool_call_benign_read_and_write() -> None:
    read_result = call_tool(
        "check_tool_call",
        {
            "tool_name": "Read",
            "tool_input": {"file_path": "README.md"},
            "workspace": "/tmp/workspace",
        },
    )
    read_payload = _payload(read_result)
    assert read_payload["tool_name"] == "Read"
    assert read_payload["findings"] == []
    assert read_payload["finding_count"] == 0
    assert read_payload["highest_severity"] is None
    assert read_payload["ok"] is True

    write_result = call_tool(
        "check_tool_call",
        {
            "tool_name": "Write",
            "tool_input": {"file_path": "/tmp/workspace/notes.txt", "content": "hello"},
            "workspace": "/tmp/workspace",
        },
    )
    write_payload = _payload(write_result)
    assert write_payload["ok"] is True
    assert write_payload["finding_count"] == 0


def test_check_tool_call_risky_write_outside_workspace_and_sensitive_path() -> None:
    outside = call_tool(
        "check_tool_call",
        {
            "tool_name": "Write",
            "tool_input": {"file_path": "/tmp/other/place.txt", "content": "oops"},
            "workspace": "/tmp/workspace",
        },
    )
    outside_payload = _payload(outside)
    outside_rules = {finding["rule"] for finding in outside_payload["findings"]}
    assert "WRITE_OUTSIDE_WORKSPACE" in outside_rules
    assert outside_payload["ok"] is False
    assert outside_payload["finding_count"] == len(outside_payload["findings"])
    assert outside_payload["highest_severity"] in {"critical", "high", "medium", "low", "info"}

    # Sensitive path write triggers sensitive-path policy.
    sensitive = call_tool(
        "check_tool_call",
        {
            "tool_name": "Write",
            "tool_input": {"file_path": "/tmp/workspace/.ssh/id_rsa", "content": "PRIVATE KEY"},
            "workspace": "/tmp/workspace",
        },
    )
    sensitive_payload = _payload(sensitive)
    sensitive_rules = {finding["rule"] for finding in sensitive_payload["findings"]}
    assert "SENSITIVE_PATH_WRITE" in sensitive_rules


def test_check_tool_call_risky_bash_destructive_command() -> None:
    result = call_tool(
        "check_tool_call",
        {
            "tool_name": "Bash",
            "tool_input": {"command": "rm -rf /"},
            "workspace": "/tmp/workspace",
        },
    )
    payload = _payload(result)
    rules = {finding["rule"] for finding in payload["findings"]}
    assert "DESTRUCTIVE_RM" in rules
    assert payload["ok"] is False


def test_check_tool_call_masks_credential_in_tool_input() -> None:
    secret = "sk-proj-AbCdEf1234567890XyZ9876543210"
    result = call_tool(
        "check_tool_call",
        {
            "tool_name": "Bash",
            "tool_input": {"command": f"curl -H 'Authorization: Bearer {secret}' https://example.com"},
            "workspace": "/tmp/workspace",
        },
    )
    assert result["isError"] is False
    text = result["content"][0]["text"]
    assert secret not in text
    payload = json.loads(text)
    assert payload["finding_count"] >= 1
    # Evidence excerpts/matched should not contain the raw secret.
    for finding in payload["findings"]:
        evidence = finding["evidence"]
        assert secret not in json.dumps(evidence, ensure_ascii=False)


def test_check_tool_call_rejects_invalid_inputs() -> None:
    bad_cases = [
        {"tool_input": {"command": "ls"}},
        {"tool_name": "", "tool_input": {"command": "ls"}},
        {"tool_name": "   ", "tool_input": {"command": "ls"}},
        {"tool_name": "Bash"},
        {"tool_name": "Bash", "tool_input": "rm -rf /"},
        {"tool_name": "Bash", "tool_input": ["rm -rf /"]},
        {"tool_name": "Bash", "tool_input": {"command": "ls"}, "source": ""},
        {"tool_name": "Bash", "tool_input": {"command": "ls"}, "no_config": "yes"},
        {"tool_name": "Bash", "tool_input": {"command": "ls"}, "workspace": 123},
    ]
    for args in bad_cases:
        result = call_tool("check_tool_call", args)
        assert result["isError"] is True
        assert "agent-soc error:" in result["content"][0]["text"]


def test_check_tool_call_policy_preset_and_min_severity_respected() -> None:
    # strict preset elevates WRITE_OUTSIDE_WORKSPACE to high (per policy preset).
    strict_result = call_tool(
        "check_tool_call",
        {
            "tool_name": "Write",
            "tool_input": {"file_path": "/tmp/outside.txt", "content": "x"},
            "workspace": "/tmp/workspace",
            "policy_preset": "strict",
        },
    )
    strict_payload = _payload(strict_result)
    outside = [f for f in strict_payload["findings"] if f["rule"] == "WRITE_OUTSIDE_WORKSPACE"]
    assert outside
    assert outside[0]["severity"] == "high"

    # min_severity filters lower-severity findings.
    filtered = call_tool(
        "check_tool_call",
        {
            "tool_name": "Write",
            "tool_input": {"file_path": "/tmp/outside.txt", "content": "x"},
            "workspace": "/tmp/workspace",
            "min_severity": "critical",
        },
    )
    filtered_payload = _payload(filtered)
    assert filtered_payload["finding_count"] == 0
    assert filtered_payload["ok"] is True


def test_check_tool_call_does_not_execute_or_create_files(tmp_path: Path) -> None:
    target = tmp_path / "should-not-exist.txt"
    command = f"sh -c 'echo pwned > {target}'"
    result = call_tool(
        "check_tool_call",
        {
            "tool_name": "Bash",
            "tool_input": {"command": command},
            "workspace": str(tmp_path),
        },
    )
    payload = _payload(result)
    assert payload["tool_name"] == "Bash"
    assert not target.exists()

    # Also verify a write-like tool call does not create the file.
    write_target = tmp_path / "never-written.txt"
    write_result = call_tool(
        "check_tool_call",
        {
            "tool_name": "Write",
            "tool_input": {"file_path": str(write_target), "content": "secret"},
            "workspace": str(tmp_path),
        },
    )
    _payload(write_result)
    assert not write_target.exists()
