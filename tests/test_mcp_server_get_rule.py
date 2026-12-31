from __future__ import annotations

import json

from agent_soc.mcp_server import TOOL_DEFINITIONS, call_tool, handle_message


def _tool_call(msg_id: int, name: str, arguments: dict) -> dict:
    return {
        "jsonrpc": "2.0",
        "id": msg_id,
        "method": "tools/call",
        "params": {"name": name, "arguments": arguments},
    }


def _call_tool_result(name: str, arguments: dict) -> dict:
    resp = handle_message(_tool_call(1, name, arguments))
    assert resp["result"]["isError"] is False
    return json.loads(resp["result"]["content"][0]["text"])


def _call_tool_error(name: str, arguments: dict) -> str:
    resp = handle_message(_tool_call(1, name, arguments))
    assert resp["result"]["isError"] is True
    return resp["result"]["content"][0]["text"]


def test_get_rule_schema_requires_id() -> None:
    tool = next(t for t in TOOL_DEFINITIONS if t["name"] == "get_rule")
    props = tool["inputSchema"]["properties"]
    assert props["id"]["type"] == "string"
    assert props["id"]["minLength"] == 1
    assert tool["inputSchema"]["required"] == ["id"]


def test_get_rule_returns_full_rule_details() -> None:
    rule = _call_tool_result("get_rule", {"id": "SECRET_IN_TOOL_OUTPUT"})
    assert rule["id"] == "SECRET_IN_TOOL_OUTPUT"
    assert rule["title"]
    assert rule["category"]
    assert rule["default_severity"]
    assert rule["description"]
    assert rule["remediation"]
    assert rule["limitations"]


def test_get_rule_id_lookup_is_case_insensitive() -> None:
    lower = _call_tool_result("get_rule", {"id": "secret_in_tool_output"})
    assert lower["id"] == "SECRET_IN_TOOL_OUTPUT"
    assert lower == _call_tool_result("get_rule", {"id": "SECRET_IN_TOOL_OUTPUT"})


def test_get_rule_matches_list_rules_entry() -> None:
    listed = _call_tool_result("list_rules", {})
    assert isinstance(listed, list)
    listed_by_id = next(r for r in listed if r["id"] == "SECRET_IN_TOOL_OUTPUT")
    rule = _call_tool_result("get_rule", {"id": "SECRET_IN_TOOL_OUTPUT"})
    assert rule == listed_by_id


def test_get_rule_unknown_id_returns_error() -> None:
    msg = _call_tool_error("get_rule", {"id": "NO_SUCH_RULE"})
    assert "rule not found" in msg


def test_get_rule_invalid_inputs_return_error() -> None:
    for args in [{}, {"id": ""}, {"id": "   "}, {"id": 1}]:
        msg = _call_tool_error("get_rule", args)
        assert msg.startswith("agent-soc error:")
        assert "id is required" in msg


def test_get_rule_via_call_tool_direct() -> None:
    result = call_tool("get_rule", {"id": "prompt_injection_in_tool_output"})
    assert result["isError"] is False
    rule = json.loads(result["content"][0]["text"])
    assert rule["id"] == "PROMPT_INJECTION_IN_TOOL_OUTPUT"
