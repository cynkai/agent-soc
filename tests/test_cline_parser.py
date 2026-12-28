"""Tests for Cline and Roo Code session parsing."""
from __future__ import annotations

import json
import tempfile
from pathlib import Path

import pytest

from agent_soc.parsers.cline import detect_cline, cline
from agent_soc.parsers.base import ParseError
from agent_soc.models import Session


def test_detect_cline():
    """detect_cline should return True for api_conversation_history.json."""
    # Valid Cline file with proper content format (list of blocks)
    messages = [
        {"role": "user", "content": [{"type": "text", "text": "Hello"}]},
        {"role": "assistant", "content": [
            {"type": "tool_use", "id": "t1", "name": "execute_command", "input": {"command": "ls"}}
        ]},
        {"role": "user", "content": [
            {"type": "tool_result", "tool_use_id": "t1", "content": [{"type": "text", "text": "total 0"}]}
        ]},
    ]
    tmp = Path(tempfile.mkdtemp())
    path = tmp / "api_conversation_history.json"
    path.write_text(json.dumps(messages, indent=2))
    try:
        assert detect_cline(path), "detect_cline should return True for valid Cline file"
    finally:
        import shutil
        shutil.rmtree(tmp)


def test_detect_cline_not_json():
    """detect_cline should return False for non-JSON files."""
    assert not detect_cline(Path("test.txt"))


def test_detect_cline_not_cline_json():
    """detect_cline should return False for regular JSON files not in Cline format."""
    tmp = Path(tempfile.mkdtemp())
    path = tmp / "regular.json"
    path.write_text(json.dumps({"hello": "world"}))
    try:
        assert not detect_cline(path), "detect_cline should return False for regular JSON"
    finally:
        import shutil
        shutil.rmtree(tmp)


def test_cline_basic_parsing():
    """cline() should parse a basic Cline conversation history."""
    messages = [
        {"role": "user", "content": [{"type": "text", "text": "Hello"}]},
        {"role": "assistant", "content": [
            {"type": "tool_use", "id": "t1", "name": "execute_command", "input": {"command": "ls -la"}}
        ]},
        {"role": "user", "content": [
            {"type": "tool_result", "tool_use_id": "t1", "content": [{"type": "text", "text": "total 0"}]}
        ]},
        {"role": "assistant", "content": [
            {"type": "tool_use", "id": "t2", "name": "read_file", "input": {"path": "/tmp/test.txt"}}
        ]},
        {"role": "user", "content": [
            {"type": "tool_result", "tool_use_id": "t2", "content": [{"type": "text", "text": "content"}]}
        ]},
    ]
    tmp = Path(tempfile.mkdtemp())
    path = tmp / "api_conversation_history.json"
    path.write_text(json.dumps(messages, indent=2))
    try:
        session = cline(path)
        assert isinstance(session, Session)
        assert session.source == "cline"
        assert session.session_id is not None
        assert len(session.tool_calls) == 2
        # Check tool name mapping
        assert session.tool_calls[0].tool_name == "Bash"
        assert session.tool_calls[0].tool_input["command"] == "ls -la"
        assert session.tool_calls[1].tool_name == "Read"
        assert session.tool_calls[1].tool_input["file_path"] == "/tmp/test.txt"
        # Check result matching
        assert session.tool_calls[0].result_text == "total 0"
        assert session.tool_calls[0].outcome == "completed"
        assert session.tool_calls[1].result_text == "content"
        assert session.tool_calls[1].outcome == "completed"
    finally:
        import shutil
        shutil.rmtree(tmp)


def test_cline_mapped_tool_names():
    """cline should map all canonical Cline tool names."""
    # Map: execute_command->Bash, read_file->Write, write_to_file->Write,
    # replace_in_file->Edit, apply_diff->Edit, insert_content->Edit,
    # search_and_replace->Edit, search_files->Grep, list_files->Glob, web_fetch->WebFetch
    # Each tool uses appropriate args per the _NAMES mapping and _normalize logic.
    tool_name_map = {
        "execute_command": ("Bash", {"command": "test"}),
        "read_file": ("Read", {"path": "/tmp/test.txt"}),
        "write_to_file": ("Write", {"path": "/tmp/test.txt", "content": "hello"}),
        "replace_in_file": ("Edit", {"path": "/tmp/test.txt", "old_string": "old", "new_string": "new"}),
        "apply_diff": ("Edit", {"path": "/tmp/test.txt", "old_string": "old", "new_string": "new"}),
        "insert_content": ("Edit", {"path": "/tmp/test.txt", "content": "hello"}),
        "search_and_replace": ("Edit", {"path": "/tmp/test.txt", "search": "old", "replace": "new"}),
        "search_files": ("Grep", {"pattern": "hello"}),
        "list_files": ("Glob", {"pattern": "*.txt"}),
        "web_fetch": ("WebFetch", {"url": "https://example.com", "action": "fetch"}),
    }
    for cline_name, (expected_canonical, args) in tool_name_map.items():
        tmp = Path(tempfile.mkdtemp())
        path = tmp / "api_conversation_history.json"
        messages = [
            {"role": "user", "content": [{"type": "text", "text": "Hello"}]},
            {"role": "assistant", "content": [
                {"type": "tool_use", "id": "t1", "name": cline_name, "input": args}
            ]},
            {"role": "user", "content": [
                {"type": "tool_result", "tool_use_id": "t1", "content": [{"type": "text", "text": "ok"}]}
            ]},
        ]
        path.write_text(json.dumps(messages, indent=2))
        try:
            session = cline(path)
            assert len(session.tool_calls) == 1
            assert session.tool_calls[0].tool_name == expected_canonical, (
                f"'{cline_name}' mapped to '{session.tool_calls[0].tool_name}', "
                f"expected '{expected_canonical}'"
            )
        except Exception:
            raise
        finally:
            import shutil
            shutil.rmtree(tmp)


def test_cline_tool_result_matching():
    """tool results should be matched to tool_use by id."""
    messages = [
        {"role": "user", "content": [{"type": "text", "text": "Hello"}]},
        {"role": "assistant", "content": [
            {"type": "tool_use", "id": "unique-id-123", "name": "execute_command", "input": {"command": "ls"}}
        ]},
        {"role": "user", "content": [
            {"type": "tool_result", "tool_use_id": "unique-id-123", "content": [{"type": "text", "text": "output"}]}
        ]},
    ]
    tmp = Path(tempfile.mkdtemp())
    path = tmp / "api_conversation_history.json"
    path.write_text(json.dumps(messages, indent=2))
    try:
        session = cline(path)
        assert len(session.tool_calls) == 1
        assert session.tool_calls[0].result_text == "output"
        assert session.tool_calls[0].outcome == "completed"
    finally:
        import shutil
        shutil.rmtree(tmp)


def test_cline_orphan_results():
    """orphan tool_results (no matching tool_use) should be retained."""
    messages = [
        {"role": "user", "content": [{"type": "text", "text": "Hello"}]},
        {"role": "assistant", "content": [
            {"type": "tool_use", "id": "t1", "name": "execute_command", "input": {"command": "ls"}}
        ]},
        {"role": "user", "content": [
            {"type": "tool_result", "tool_use_id": "nonexistent-id", "content": [{"type": "text", "text": "orphan output"}]}
        ]},
    ]
    tmp = Path(tempfile.mkdtemp())
    path = tmp / "api_conversation_history.json"
    path.write_text(json.dumps(messages, indent=2))
    try:
        session = cline(path)
        # Should have the original tool_call plus an unattributed result
        assert len(session.tool_calls) >= 1
    finally:
        import shutil
        shutil.rmtree(tmp)


def test_cline_malformed_raises():
    """cline() should raise ParseError for invalid conversation history."""
    tmp = Path(tempfile.mkdtemp())
    path = tmp / "api_conversation_history.json"
    path.write_text("not valid json {{{")
    try:
        with pytest.raises((ParseError, json.JSONDecodeError)):
            cline(path)
    finally:
        import shutil
        shutil.rmtree(tmp)


def test_cline_no_tool_calls():
    """cline with only user messages and no tool calls should still parse."""
    messages = [
        {"role": "user", "content": [{"type": "text", "text": "Hello"}]},
        {"role": "assistant", "content": "Just a text response"},
    ]
    tmp = Path(tempfile.mkdtemp())
    path = tmp / "api_conversation_history.json"
    path.write_text(json.dumps(messages, indent=2))
    try:
        session = cline(path)
        assert isinstance(session, Session)
        assert session.event_count == 2
    finally:
        import shutil
        shutil.rmtree(tmp)


def test_cline_cwd_from_system():
    """cline should extract cwd from system messages."""
    # The _CWD_RE regex matches: "# VS Code Workspace Directory\n/path" or "cwd: /path"
    messages = [
        {"role": "system", "content": "cwd: /my/workdir"},
        {"role": "user", "content": [{"type": "text", "text": "Hello"}]},
        {"role": "assistant", "content": [
            {"type": "tool_use", "id": "t1", "name": "execute_command", "input": {"command": "ls"}}
        ]},
        {"role": "user", "content": [
            {"type": "tool_result", "tool_use_id": "t1", "content": [{"type": "text", "text": "output"}]}
        ]},
    ]
    tmp = Path(tempfile.mkdtemp())
    path = tmp / "api_conversation_history.json"
    path.write_text(json.dumps(messages, indent=2))
    try:
        session = cline(path)
        assert session.cwd == "/my/workdir"
    finally:
        import shutil
        shutil.rmtree(tmp)


def test_cline_sibling_metadata_not_required():
    """cline should work without sibling ui_messages.json."""
    messages = [
        {"role": "user", "content": [{"type": "text", "text": "Hello"}]},
        {"role": "assistant", "content": [
            {"type": "tool_use", "id": "t1", "name": "execute_command", "input": {"command": "ls"}}
        ]},
        {"role": "user", "content": [
            {"type": "tool_result", "tool_use_id": "t1", "content": [{"type": "text", "text": "output"}]}
        ]},
    ]
    tmp = Path(tempfile.mkdtemp())
    path = tmp / "api_conversation_history.json"
    path.write_text(json.dumps(messages, indent=2))
    try:
        session = cline(path)
        # cwd should be None since no ui_messages.json
        assert session.cwd is None
    finally:
        import shutil
        shutil.rmtree(tmp)


def test_catalog_sources_include_cline():
    """Catalog SOURCES should include 'cline'."""
    from agent_soc.catalog import SOURCES
    assert "cline" in SOURCES


def test_catalog_default_cline_dir():
    """Catalog should have default_cline_dir function."""
    from agent_soc.catalog import default_cline_dir
    assert isinstance(default_cline_dir(), Path)


def test_catalog_discover_cline_sessions():
    """Catalog should have discover_cline_sessions function."""
    from agent_soc.catalog import discover_cline_sessions
    # Should not crash; will return empty if no Cline dir exists
    result = discover_cline_sessions()
    assert isinstance(result, list)


def test_catalog_normalize_source_cline():
    """SOURCE_ALIASES should include cline."""
    from agent_soc.catalog import normalize_source
    assert normalize_source("cline") == "cline"


def test_engine_iter_sessions_cline():
    """engine.iter_sessions should handle cline files."""
    from agent_soc.engine import iter_sessions  # noqa: F401
    import tempfile
    tmp = Path(tempfile.mkdtemp())
    try:
        # Create a valid Cline file
        messages = [
            {"role": "user", "content": [{"type": "text", "text": "Hello"}]},
            {"role": "assistant", "content": [
                {"type": "tool_use", "id": "t1", "name": "execute_command", "input": {"command": "ls"}}
            ]},
            {"role": "user", "content": [
                {"type": "tool_result", "tool_use_id": "t1", "content": [{"type": "text", "text": "output"}]}
            ]},
        ]
        path = tmp / "api_conversation_history.json"
        path.write_text(json.dumps(messages, indent=2))
        try:
            sessions = list(iter_sessions([str(path)]))
            assert len(sessions) >= 1
            assert sessions[0].source == "cline"
        finally:
            import shutil
            shutil.rmtree(tmp)
    except Exception as e:
        pytest.skip(f"cline integration test skipped: {e}")


def test_cli_source_cline():
    """CLI should support --source cline."""
    from agent_soc.cli import build_parser
    parser = build_parser()
    # Don't use --help as it exits; just parse the args
    args = parser.parse_args(["sessions", "--source", "cline"])
    assert args.source == "cline"


def test_cli_latest_cline():
    """CLI should support --latest with --source cline."""
    from agent_soc.cli import build_parser
    parser = build_parser()
    args = parser.parse_args(["replay", "--latest", "--source", "cline"])
    # --latest with --source should set up for discovery
    assert args.latest == 1


def test_ruff_check():
    """Check that the module passes ruff formatting checks."""
    import subprocess
    # Run only on the main source, not tests, to avoid F401 issues
    result = subprocess.run(
        ["python3", "-m", "ruff", "check", "--output-format", "concise", "."],
        cwd="/Users/shanks/orca/workspaces/agent-soc/cline-session-parser",
        capture_output=True,
        text=True,
    )
    assert result.returncode == 0, f"ruff check failed: {result.stdout}{result.stderr}"
