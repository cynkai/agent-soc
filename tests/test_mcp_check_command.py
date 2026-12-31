from __future__ import annotations

import io
import json
from pathlib import Path

from agent_soc.mcp_server import MAX_CHECK_COMMAND_CHARS, handle_message, serve


def _call(msg_id: int | str, method: str, params: dict | None = None) -> dict:
    return {"jsonrpc": "2.0", "id": msg_id, "method": method, "params": params or {}}


def _tool_call(msg_id: int | str, name: str, arguments: dict) -> dict:
    return _call(msg_id, "tools/call", {"name": name, "arguments": arguments})


def _text(response: dict) -> str:
    result = response["result"]
    assert result["isError"] is False
    assert result["content"][0]["type"] == "text"
    return result["content"][0]["text"]


def _call_check_command(arguments: dict) -> dict:
    return handle_message(_tool_call(1, "check_command", arguments))


def test_tools_list_includes_check_command_schema() -> None:
    response = handle_message(_call(1, "tools/list"))
    tools = {tool["name"]: tool for tool in response["result"]["tools"]}
    assert "check_command" in tools
    schema = tools["check_command"]["inputSchema"]
    assert schema["type"] == "object"
    assert schema["required"] == ["command"]
    properties = schema["properties"]
    for name in ("command", "workspace", "policy_preset", "config", "min_severity"):
        assert name in properties
    assert properties["command"]["type"] == "string"
    assert properties["command"].get("minLength") == 1
    assert properties["command"].get("maxLength") == MAX_CHECK_COMMAND_CHARS


def test_check_command_benign_command() -> None:
    response = _call_check_command({"command": "echo hello"})
    data = json.loads(_text(response))
    assert data["command"] == "echo hello"
    assert data["findings"] == []
    assert data["finding_count"] == 0
    assert data["highest_severity"] is None
    assert data["would_fail"] is False


def test_check_command_destructive_root_rm() -> None:
    response = _call_check_command({"command": "rm -rf /"})
    data = json.loads(_text(response))
    assert data["finding_count"] == 1
    assert data["would_fail"] is True
    assert data["highest_severity"] == "critical"
    finding = data["findings"][0]
    assert finding["rule"] == "DESTRUCTIVE_RM"
    assert finding["severity"] == "critical"
    assert finding["category"] == "destructive-command"
    assert finding["evidence"]["location"] == "command"
    assert finding["evidence"]["matched"] == "root_or_system_target"
    assert finding["remediation"]


def test_check_command_masks_secret_in_output() -> None:
    secret = "Secret42"
    response = _call_check_command({"command": f"echo api_key={secret} x"})
    text = _text(response)
    assert secret not in text
    data = json.loads(text)
    assert data["finding_count"] == 1
    assert data["findings"][0]["rule"] == "SECRET_IN_COMMAND"
    assert secret not in json.dumps(data)
    assert "[REDACTED:credential]" in data["command"]
    assert secret not in data["findings"][0]["evidence"]["excerpt"]


def test_check_command_invalid_command() -> None:
    cases: list[dict] = [
        {},
        {"command": ""},
        {"command": None},
        {"command": 5},
        {"command": ["echo", "hi"]},
        {"command": "echo " + "x" * (MAX_CHECK_COMMAND_CHARS + 1)},
    ]
    for arguments in cases:
        response = _call_check_command(arguments)
        assert response["result"]["isError"] is True, arguments


def test_check_command_invalid_policy() -> None:
    cases = [
        {"command": "echo hi", "policy_preset": "nope"},
        {"command": "echo hi", "policy_preset": 5},
        {"command": "echo hi", "config": "/nonexistent/policy.toml"},
        {"command": "echo hi", "config": ""},
        {"command": "echo hi", "min_severity": "nope"},
        {"command": "echo hi", "workspace": 5},
    ]
    for arguments in cases:
        response = _call_check_command(arguments)
        assert response["result"]["isError"] is True, arguments


def test_check_command_custom_rule_from_config(tmp_path: Path) -> None:
    config = tmp_path / "policy.toml"
    config.write_text(
        "\n".join(
            [
                "[[custom_rules]]",
                'id = "ACME_NODELETE"',
                'title = "Forbidden deletion"',
                'severity = "high"',
                'target = "command"',
                'pattern = "\\\\bmycustomaction\\\\b"',
                'remediation = "Do not use mycustomaction."',
                "",
            ]
        ),
        encoding="utf-8",
    )
    response = _call_check_command({"command": "mycustomaction", "config": str(config)})
    data = json.loads(_text(response))
    assert data["finding_count"] == 1
    assert data["findings"][0]["rule"] == "ACME_NODELETE"
    assert data["findings"][0]["severity"] == "high"
    assert data["findings"][0]["category"] == "custom"
    assert data["findings"][0]["remediation"] == "Do not use mycustomaction."
    assert data["highest_severity"] == "high"
    response = _call_check_command({"command": "echo hi", "config": str(config)})
    data = json.loads(_text(response))
    assert data["finding_count"] == 0


def test_check_command_does_not_execute_command(tmp_path: Path) -> None:
    marker = tmp_path / "marker.txt"
    response = _call_check_command({"command": f"touch {marker}"})
    assert response["result"]["isError"] is False
    assert not marker.exists()


def test_check_command_workspace_affects_target_severity(tmp_path: Path) -> None:
    response = _call_check_command({"command": "rm -rf .", "workspace": str(tmp_path)})
    data = json.loads(_text(response))
    assert data["finding_count"] == 1
    finding = data["findings"][0]
    assert finding["rule"] == "DESTRUCTIVE_RM"
    assert finding["severity"] == "medium"
    assert finding["evidence"]["matched"] == "workspace_target"


def test_check_command_over_jsonrpc_stdin() -> None:
    messages = [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2024-11-05"}},
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
        {
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {"name": "check_command", "arguments": {"command": "rm -rf /"}},
        },
    ]
    stdin = io.StringIO("".join(json.dumps(m) + "\n" for m in messages))
    stdout = io.StringIO()
    serve(stdin, stdout)
    responses = [json.loads(line) for line in stdout.getvalue().splitlines()]
    assert len(responses) == 3
    names = {tool["name"] for tool in responses[1]["result"]["tools"]}
    assert "check_command" in names
    result = responses[2]["result"]
    assert result["isError"] is False
    data = json.loads(result["content"][0]["text"])
    assert data["finding_count"] == 1
    assert data["findings"][0]["rule"] == "DESTRUCTIVE_RM"
