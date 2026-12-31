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


def _rules(arguments: dict | None = None) -> list[dict]:
    resp = handle_message(_tool_call(1, "list_rules", arguments or {}))
    assert resp["result"]["isError"] is False
    return json.loads(resp["result"]["content"][0]["text"])


def _rules_error(arguments: dict) -> str:
    resp = handle_message(_tool_call(1, "list_rules", arguments))
    assert resp["result"]["isError"] is True
    return resp["result"]["content"][0]["text"]


def test_list_rules_schema_exposes_filter_args() -> None:
    tool = next(t for t in TOOL_DEFINITIONS if t["name"] == "list_rules")
    props = tool["inputSchema"]["properties"]
    assert props["category"]["type"] == "string"
    assert props["severity"]["type"] == "string"
    assert props["severity"]["enum"] == ["info", "low", "medium", "high", "critical"]
    assert props["search"]["type"] == "string"
    assert props["id"]["type"] == "string"
    assert tool["inputSchema"].get("required", []) == []


def test_list_rules_no_args_returns_all_rules() -> None:
    rules = _rules({})
    assert isinstance(rules, list)
    assert rules
    # same shape as before
    assert any(r["id"] == "SECRET_IN_TOOL_OUTPUT" for r in rules)
    for r in rules:
        assert set(r.keys()) == {
            "id",
            "title",
            "category",
            "default_severity",
            "description",
            "remediation",
            "limitations",
        }


def test_list_rules_filter_category_exact() -> None:
    rules = _rules({"category": "secret-exposure"})
    assert rules
    assert all(r["category"] == "secret-exposure" for r in rules)
    ids = {r["id"] for r in rules}
    assert "SECRET_IN_TOOL_OUTPUT" in ids
    assert "REMOTE_CODE_EXECUTION" not in ids


def test_list_rules_filter_severity_exact_default() -> None:
    rules = _rules({"severity": "critical"})
    assert rules
    assert all(r["default_severity"] == "critical" for r in rules)
    assert all(r["id"] != "GIT_HISTORY_REWRITE" for r in rules)


def test_list_rules_filter_search_case_insensitive_literal() -> None:
    by_id = _rules({"search": "secret_in_tool_output"})
    assert [r["id"] for r in by_id] == ["SECRET_IN_TOOL_OUTPUT"]

    by_title = _rules({"search": "CREDENTIAL"})
    assert any(r["id"] == "CREDENTIAL_ACCESS" for r in by_title)

    by_desc = _rules({"search": "credential-like"})
    assert any(r["id"] == "SECRET_IN_FILE_WRITE" for r in by_desc)

    # literal (not regex) - dot should not match arbitrary chars
    assert _rules({"search": "SECRET.IN"}) == []


def test_list_rules_filter_id_exact_case_insensitive() -> None:
    rules = _rules({"id": "secret_in_tool_output"})
    assert len(rules) == 1
    assert rules[0]["id"] == "SECRET_IN_TOOL_OUTPUT"

    # exact match, not substring
    assert _rules({"id": "SECRET_IN"}) == []


def test_list_rules_filters_combine() -> None:
    rules = _rules(
        {
            "search": "command",
            "category": "destructive-command",
            "severity": "critical",
        }
    )
    assert rules
    assert all(r["category"] == "destructive-command" for r in rules)
    assert all(r["default_severity"] == "critical" for r in rules)
    assert all(
        "command" in r["id"].casefold()
        or "command" in r["title"].casefold()
        or "command" in r["description"].casefold()
        for r in rules
    )

    # combine with id
    rules = _rules({"category": "secret-exposure", "id": "SECRET_IN_TOOL_OUTPUT"})
    assert [r["id"] for r in rules] == ["SECRET_IN_TOOL_OUTPUT"]
    assert _rules({"category": "destructive-command", "id": "SECRET_IN_TOOL_OUTPUT"}) == []


def test_list_rules_no_match_returns_empty_list() -> None:
    assert _rules({"search": "NONEXISTENT123"}) == []
    assert _rules({"id": "NONEXISTENT_RULE_XYZ"}) == []


def test_list_rules_invalid_types_and_values_return_iserror() -> None:
    # wrong types
    for args in [
        {"category": 1},
        {"severity": 1},
        {"search": ["x"]},
        {"id": {"a": "b"}},
    ]:
        msg = _rules_error(args)
        assert msg.startswith("agent-soc error:")

    # invalid values
    msg = _rules_error({"category": "nope"})
    assert "category must be one of:" in msg
    msg = _rules_error({"severity": "urgent"})
    assert "severity must be one of:" in msg
    msg = _rules_error({"severity": "CRITICAL"})
    assert "severity must be one of:" in msg


def test_list_rules_via_call_tool_direct() -> None:
    # smoke via call_tool() as requested
    result = call_tool("list_rules", {"search": "secret", "severity": "high"})
    assert result["isError"] is False
    rules = json.loads(result["content"][0]["text"])
    assert rules
    assert all(r["default_severity"] == "high" for r in rules)
    assert all(
        "secret" in r["id"].casefold()
        or "secret" in r["title"].casefold()
        or "secret" in r["description"].casefold()
        for r in rules
    )
