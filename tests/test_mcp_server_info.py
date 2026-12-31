from __future__ import annotations

import json

from agent_soc import __version__
from agent_soc.catalog import SOURCES
from agent_soc.mcp_server import SUPPORTED_PROTOCOLS, call_tool, handle_message
from agent_soc.report import rules_as_dicts


def _call(msg_id: int | str, method: str, params: dict | None = None) -> dict:
    return {"jsonrpc": "2.0", "id": msg_id, "method": method, "params": params or {}}


def _payload(result: dict) -> dict:
    assert result["isError"] is False
    assert result["content"][0]["type"] == "text"
    return json.loads(result["content"][0]["text"])


def test_tools_list_includes_server_info_schema() -> None:
    resp = handle_message(_call(1, "tools/list"))
    tools = {tool["name"]: tool for tool in resp["result"]["tools"]}
    assert "server_info" in tools
    schema = tools["server_info"]["inputSchema"]
    assert schema["type"] == "object"
    assert schema["properties"] == {}
    assert "required" not in schema


def test_server_info_returns_deterministic_metadata() -> None:
    expected = {
        "version": __version__,
        "builtin_rule_count": len(rules_as_dicts()),
        "supported_sources": list(SOURCES),
        "supported_mcp_protocol_versions": list(SUPPORTED_PROTOCOLS),
    }

    first = _payload(call_tool("server_info", {}))
    second = _payload(call_tool("server_info", {}))

    assert first == expected
    assert second == expected
    assert first["builtin_rule_count"] > 0
    assert "claude-code" in first["supported_sources"]
    assert "2024-11-05" in first["supported_mcp_protocol_versions"]


def test_server_info_requires_no_inputs() -> None:
    payload = _payload(call_tool("server_info", None))
    assert payload["version"] == __version__
    assert isinstance(payload["builtin_rule_count"], int)
    assert isinstance(payload["supported_sources"], list)
    assert isinstance(payload["supported_mcp_protocol_versions"], list)
