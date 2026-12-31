from __future__ import annotations

import json

from agent_soc.mcp_server import MAX_REDACT_TEXT_BYTES, call_tool, handle_message


def _call(msg_id: int | str, method: str, params: dict | None = None) -> dict:
    return {"jsonrpc": "2.0", "id": msg_id, "method": method, "params": params or {}}


def _payload(result: dict) -> dict:
    assert result["isError"] is False
    return json.loads(result["content"][0]["text"])


def _error_text(result: dict) -> str:
    assert result["isError"] is True
    return result["content"][0]["text"]


def test_tools_list_includes_redact_text_schema() -> None:
    resp = handle_message(_call(1, "tools/list"))
    tools = {tool["name"]: tool for tool in resp["result"]["tools"]}
    assert "redact_text" in tools
    schema = tools["redact_text"]["inputSchema"]
    assert schema["type"] == "object"
    assert schema["required"] == ["text"]
    props = schema["properties"]
    assert list(props.keys()) == ["text"]
    assert props["text"]["type"] == "string"
    assert props["text"].get("minLength") == 1


def test_redact_text_rejects_missing_empty_or_non_string_text() -> None:
    for args in ({}, {"text": ""}, {"text": None}, {"text": 123}, {"text": ["x"]}):
        result = call_tool("redact_text", args)
        msg = _error_text(result)
        assert "text is required and must be a non-empty string" in msg


def test_redact_text_rejects_oversized_text() -> None:
    text = "a" * (MAX_REDACT_TEXT_BYTES + 1)
    result = call_tool("redact_text", {"text": text})
    msg = _error_text(result)
    assert "text is too large" in msg
    assert str(MAX_REDACT_TEXT_BYTES) in msg


def test_redact_text_masks_secret_and_reports_changed() -> None:
    secret = "sk-proj-abc123def456ghi789jkl012mno345pqr678stu901vwx234yz"
    text = f"token={secret}"
    result = call_tool("redact_text", {"text": text})
    payload = _payload(result)
    assert payload["changed"] is True
    assert isinstance(payload["redacted"], str)
    assert secret not in payload["redacted"]
    assert "[REDACTED:" in payload["redacted"]
    # deterministic shape
    assert list(payload.keys()) == ["redacted", "changed"]


def test_redact_text_clean_text_unchanged() -> None:
    text = "hello world\nno secrets here"
    result = call_tool("redact_text", {"text": text})
    payload = _payload(result)
    assert payload == {"redacted": text, "changed": False}


def test_redact_text_is_deterministic() -> None:
    text = "api_key=sk-ant-api03-abc123def456ghi789jkl012mno345pqr678stu901vwx234yz"
    r1 = _payload(call_tool("redact_text", {"text": text}))
    r2 = _payload(call_tool("redact_text", {"text": text}))
    assert r1 == r2
    assert r1["changed"] is True
    assert "sk-ant-" not in r1["redacted"]


def test_redact_text_does_not_accept_or_require_other_args() -> None:
    # optional none: extra args are ignored like other tools
    result = call_tool("redact_text", {"text": "hello", "extra": "ignored"})
    payload = _payload(result)
    assert payload == {"redacted": "hello", "changed": False}
