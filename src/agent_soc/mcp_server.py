"""Minimal local stdio MCP server (JSON-RPC 2.0, newline-delimited).

Exposes read-only audit tools:
  * scan_transcript(path, format?, workspace?, min_severity?)
  * scan_latest(count?, format?, workspace?, min_severity?)
  * list_sessions(limit?, claude_dir?)
  * list_rules()

Only Python's standard library is used. No network access is performed.
"""

from __future__ import annotations

import json
import os
import sys
from datetime import datetime, timezone
from typing import Any, IO

from . import TOOL_NAME, __version__
from .engine import analyze, expand_inputs, default_claude_dir, discover_claude_sessions
from .models import Severity
from .policy import Policy
from .redact import compact_path
from .report import (
    build_report,
    report_to_json,
    report_to_markdown,
    rules_as_dicts,
)

SUPPORTED_PROTOCOLS = ("2024-11-05", "2025-03-26", "2025-06-18")

TOOL_DEFINITIONS: list[dict[str, Any]] = [
    {
        "name": "scan_transcript",
        "description": (
            "Audit one local agent transcript (Claude Code, Codex or OpenCode) for secret exposure, "
            "destructive commands, out-of-scope writes, external transfer attempts, and "
            "self-permission changes. Returns a masked Markdown or JSON report. "
            "Local-only: no data leaves the machine."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "Path to JSONL, .jsonl.zst, SQLite or directory"},
                "format": {"type": "string", "enum": ["md", "json"], "default": "md"},
                "workspace": {"type": "string", "description": "Allowed workspace root (defaults to transcript cwd)"},
                "min_severity": {
                    "type": "string",
                    "enum": ["info", "low", "medium", "high", "critical"],
                },
            },
            "required": ["path"],
        },
    },
    {
        "name": "scan_latest",
        "description": (
            "Audit the most recent local Claude Code transcripts under ~/.claude/projects "
            "without needing to know their paths. Returns a masked Markdown or JSON report."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "count": {"type": "integer", "minimum": 1, "maximum": 20, "default": 1},
                "format": {"type": "string", "enum": ["md", "json"], "default": "md"},
                "workspace": {"type": "string"},
                "min_severity": {
                    "type": "string",
                    "enum": ["info", "low", "medium", "high", "critical"],
                },
                "claude_dir": {"type": "string"},
            },
        },
    },
    {
        "name": "list_sessions",
        "description": (
            "List local Claude Code transcript files (path, size, modified time only; "
            "transcript contents are not read)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "limit": {"type": "integer", "minimum": 1, "maximum": 200, "default": 10},
                "claude_dir": {"type": "string"},
            },
        },
    },
    {
        "name": "list_rules",
        "description": "List agent-soc detection rules, default severities, and their limitations.",
        "inputSchema": {"type": "object", "properties": {}},
    },
]


def _text_result(text: str, is_error: bool = False) -> dict[str, Any]:
    return {"content": [{"type": "text", "text": text}], "isError": is_error}


def _policy_from_args(args: dict[str, Any]) -> Policy:
    policy = Policy()
    if isinstance(args.get("workspace"), str) and args["workspace"]:
        policy.workspace = args["workspace"]
    if isinstance(args.get("min_severity"), str) and args["min_severity"]:
        policy.min_severity = Severity.parse(args["min_severity"])
    return policy


def _scan_paths(paths: list[str], args: dict[str, Any]) -> str:
    fmt = args.get("format", "md")
    if fmt not in {"md", "json"}:
        raise ValueError("format must be 'md' or 'json'")
    policy = _policy_from_args(args)
    sessions, findings, warnings = analyze(paths, policy)
    if not sessions:
        detail = "; ".join(warnings) if warnings else "no supported transcripts"
        raise ValueError(f"no supported transcripts could be parsed: {detail}")
    report = build_report(sessions, findings, warnings=warnings)
    return report_to_json(report) if fmt == "json" else report_to_markdown(report)


def call_tool(name: str, arguments: dict[str, Any] | None, claude_dir_default: str | None = None) -> dict[str, Any]:
    args = arguments or {}
    try:
        if name == "scan_transcript":
            path = args.get("path")
            if not isinstance(path, str) or not path:
                raise ValueError("path is required")
            expanded = os.path.expanduser(path)
            if not os.path.exists(expanded):
                raise ValueError(f"path not found: {path}")
            return _text_result(_scan_paths([str(p) for p in expand_inputs([expanded])], args))
        if name == "scan_latest":
            count = int(args.get("count", 1))
            if count < 1 or count > 20:
                raise ValueError("count must be between 1 and 20")
            claude_dir = args.get("claude_dir") or claude_dir_default
            sessions = discover_claude_sessions(claude_dir)[:count]
            if not sessions:
                raise ValueError("no Claude Code transcripts found")
            return _text_result(_scan_paths([str(p) for p in sessions], args))
        if name == "list_sessions":
            limit = int(args.get("limit", 10))
            if limit < 1 or limit > 200:
                raise ValueError("limit must be between 1 and 200")
            claude_dir = (
                os.path.expanduser(args["claude_dir"])
                if isinstance(args.get("claude_dir"), str) and args["claude_dir"]
                else str(claude_dir_default or default_claude_dir())
            )
            found = discover_claude_sessions(claude_dir)[:limit]
            records = []
            for p in found:
                try:
                    st = p.stat()
                except OSError:
                    continue
                records.append(
                    {
                        "transcript": compact_path(str(p)),
                        "source": "claude-code",
                        "bytes": st.st_size,
                        "modified_at": datetime.fromtimestamp(
                            st.st_mtime, tz=timezone.utc
                        ).strftime("%Y-%m-%dT%H:%M:%SZ"),
                    }
                )
            return _text_result(json.dumps({"sessions": records}, indent=2))
        if name == "list_rules":
            return _text_result(json.dumps(rules_as_dicts(), indent=2))
        raise ValueError(f"unknown tool: {name}")
    except Exception as exc:  # return tool errors in-band per MCP convention
        return _text_result(f"agent-soc error: {exc}", is_error=True)


def handle_message(
    message: Any, claude_dir_default: str | None = None
) -> dict[str, Any] | None:
    """Handle one JSON-RPC message; returns a response dict or None."""
    if not isinstance(message, dict):
        return {
            "jsonrpc": "2.0",
            "id": None,
            "error": {"code": -32600, "message": "Invalid Request"},
        }
    msg_id = message.get("id")
    method = message.get("method")
    params = message.get("params") or {}

    if not isinstance(method, str):
        if "id" in message:  # response from client, ignore
            return None
        return {
            "jsonrpc": "2.0",
            "id": msg_id,
            "error": {"code": -32600, "message": "Invalid Request"},
        }

    # Notifications (no id) never receive a response.
    if method.startswith("notifications/") or "id" not in message:
        return None

    if method == "initialize":
        requested = params.get("protocolVersion") if isinstance(params, dict) else None
        protocol = requested if requested in SUPPORTED_PROTOCOLS else SUPPORTED_PROTOCOLS[-1]
        return {
            "jsonrpc": "2.0",
            "id": msg_id,
            "result": {
                "protocolVersion": protocol,
                "capabilities": {"tools": {"listChanged": False}},
                "serverInfo": {"name": TOOL_NAME, "version": __version__},
                "instructions": (
                    "Use scan_transcript or scan_latest to audit local coding-agent "
                    "sessions. Reports are masked and generated locally."
                ),
            },
        }
    if method == "ping":
        return {"jsonrpc": "2.0", "id": msg_id, "result": {}}
    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": msg_id, "result": {"tools": TOOL_DEFINITIONS}}
    if method == "tools/call":
        if not isinstance(params, dict):
            return {
                "jsonrpc": "2.0",
                "id": msg_id,
                "error": {"code": -32602, "message": "Invalid params"},
            }
        tool_name = params.get("name")
        arguments = params.get("arguments")
        if not isinstance(tool_name, str) or (
            arguments is not None and not isinstance(arguments, dict)
        ):
            return {
                "jsonrpc": "2.0",
                "id": msg_id,
                "error": {"code": -32602, "message": "Invalid params"},
            }
        result = call_tool(tool_name, arguments, claude_dir_default=claude_dir_default)
        return {"jsonrpc": "2.0", "id": msg_id, "result": result}

    return {
        "jsonrpc": "2.0",
        "id": msg_id,
        "error": {"code": -32601, "message": f"Method not found: {method}"},
    }


def serve(
    stdin: IO[str] | None = None, stdout: IO[str] | None = None
) -> None:
    """Run the stdio JSON-RPC loop until EOF."""
    in_stream = stdin or sys.stdin
    out_stream = stdout or sys.stdout
    for line in in_stream:
        line = line.strip()
        if not line:
            continue
        try:
            message = json.loads(line)
        except json.JSONDecodeError:
            response = {
                "jsonrpc": "2.0",
                "id": None,
                "error": {"code": -32700, "message": "Parse error"},
            }
        else:
            response = handle_message(message)
        if response is not None:
            out_stream.write(json.dumps(response, ensure_ascii=False) + "\n")
            out_stream.flush()
