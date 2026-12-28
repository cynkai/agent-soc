from __future__ import annotations

import json
from pathlib import Path

from agent_soc.cli import main as cli_main
from agent_soc.mcp_server import handle_message

FIXTURES = Path(__file__).resolve().parent / "fixtures"


def _call(msg_id: int | str, method: str, params: dict | None = None) -> dict:
    return {"jsonrpc": "2.0", "id": msg_id, "method": method, "params": params or {}}


def _tool_call(msg_id: int | str, name: str, arguments: dict) -> dict:
    return _call(msg_id, "tools/call", {"name": name, "arguments": arguments})


def _scan_text(response: dict) -> str:
    return response["result"]["content"][0]["text"]


def _write_baseline(paths: list[Path], baseline: Path) -> None:
    args = ["scan", "--no-config", "--quiet", "--write-baseline", str(baseline)]
    assert cli_main([*args, *(str(path) for path in paths)]) == 0


def test_session_stats_schema_exposed() -> None:
    response = handle_message(_call(1, "tools/list"))
    tools = {tool["name"]: tool for tool in response["result"]["tools"]}
    assert "session_stats" in tools
    schema = tools["session_stats"]["inputSchema"]
    props = schema["properties"]
    from agent_soc.catalog import SOURCES
    assert props["source"]["enum"] == list(SOURCES)
    assert props["source"]["default"] == "claude-code"
    assert props["since"]["default"] == "7d"
    for key in ("until", "claude_dir", "codex_dir", "gemini_dir", "copilot_dir", "opencode_db"):
        assert key in props
    for key in ("config", "no_config", "policy_preset", "min_severity", "baseline", "workspace"):
        assert key in props
    assert "required" not in schema or "path" not in schema.get("required", [])


def test_session_stats_returns_aggregate_json(tmp_path: Path) -> None:
    claude_dir = tmp_path / "claude"
    claude_dir.mkdir()
    sample = claude_dir / "sess.jsonl"
    sample.write_bytes((FIXTURES / "claude_code_suspicious.jsonl").read_bytes())

    response = handle_message(
        _tool_call(
            1,
            "session_stats",
            {"source": "claude-code", "claude_dir": str(claude_dir), "since": "3650d", "no_config": True},
        )
    )
    assert response["result"]["isError"] is False
    data = json.loads(_scan_text(response))
    assert data["schema_version"] == 1
    assert data["since"] == "3650d"
    assert data["sessions_scanned"] == 1
    assert data["tool_calls_analyzed"] > 0
    assert data["findings"] > 0
    assert isinstance(data["partial_sessions"], int)
    assert isinstance(data["skipped_files"], int)
    assert data["high_or_critical_sessions"] == 1
    assert "by_severity" in data
    assert "by_rule" in data
    assert "by_day" in data
    assert "by_agent" in data
    assert "claude-code" in data["by_agent"]
    assert data["by_agent"]["claude-code"]["sessions_scanned"] == 1
    # deterministic formatting
    assert _scan_text(response) == json.dumps(data, indent=2, ensure_ascii=False)


def test_session_stats_alias_name(tmp_path: Path) -> None:
    claude_dir = tmp_path / "claude"
    claude_dir.mkdir()
    (claude_dir / "sess.jsonl").write_bytes((FIXTURES / "claude_code_clean.jsonl").read_bytes())
    response = handle_message(
        _tool_call(1, "stats_summary", {"claude_dir": str(claude_dir), "since": "3650d"})
    )
    assert response["result"]["isError"] is False
    data = json.loads(_scan_text(response))
    assert data["sessions_scanned"] == 1
    assert data["findings"] == 0


def test_session_stats_baseline_suppresses(tmp_path: Path) -> None:
    claude_dir = tmp_path / "claude"
    claude_dir.mkdir()
    sample = claude_dir / "sess.jsonl"
    sample.write_bytes((FIXTURES / "claude_code_suspicious.jsonl").read_bytes())
    baseline = tmp_path / "baseline.json"
    _write_baseline([sample], baseline)

    response = handle_message(
        _tool_call(
            1,
            "session_stats",
            {
                "claude_dir": str(claude_dir),
                "since": "3650d",
                "baseline": str(baseline),
                "no_config": True,
            },
        )
    )
    assert response["result"]["isError"] is False
    data = json.loads(_scan_text(response))
    assert data["baseline_suppressed"] > 0
    assert data["findings"] == 0
    assert data["high_or_critical_sessions"] == 0


def test_session_stats_invalid_inputs() -> None:
    for args in [
        {"source": "nope"},
        {"since": "yesterday"},
        {"until": "nope"},
        {"since": 7},
        {"until": 1},
        {"claude_dir": 1},
        {"codex_dir": 1},
        {"no_config": "yes"},
        {"baseline": ""},
        {"source": "all", "since": "bad"},
    ]:
        response = handle_message(_tool_call(1, "session_stats", args))
        assert response["result"]["isError"] is True, args


def test_session_stats_policy_options_and_min_severity(tmp_path: Path) -> None:
    claude_dir = tmp_path / "claude"
    claude_dir.mkdir()
    (claude_dir / "sess.jsonl").write_bytes((FIXTURES / "claude_code_suspicious.jsonl").read_bytes())

    base = handle_message(
        _tool_call(1, "session_stats", {"claude_dir": str(claude_dir), "since": "3650d", "no_config": True})
    )
    strict = handle_message(
        _tool_call(
            2,
            "session_stats",
            {
                "claude_dir": str(claude_dir),
                "since": "3650d",
                "policy_preset": "strict",
                "min_severity": "high",
            },
        )
    )
    assert base["result"]["isError"] is False
    assert strict["result"]["isError"] is False
    base_data = json.loads(_scan_text(base))
    strict_data = json.loads(_scan_text(strict))
    # strict+min_severity=high should not increase findings; usually fewer/equal
    assert strict_data["findings"] <= base_data["findings"]
    assert strict_data["sessions_scanned"] == 1
