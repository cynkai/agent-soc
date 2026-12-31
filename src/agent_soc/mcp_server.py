"""Minimal local stdio MCP server (JSON-RPC 2.0, newline-delimited).

Exposes read-only audit tools:
  * scan_transcript(path, format?, policy_preset?, config?, workspace?, min_severity?, baseline?)
  * scan_latest(count?, source?, format?, policy_preset?, config?, workspace?, min_severity?, ..., baseline?, since?, until?)
  * list_sessions(limit?, source?, search?, claude_dir?, codex_dir?, gemini_dir?, copilot_dir?, cline_dir?, opencode_db?, since?, until?)
  * list_rules()
  * get_rule(id)
  * server_info()
  * check_command(command, workspace?, policy_preset?, config?, min_severity?)
  * scan_text(text, label?, source?, workspace?, policy_preset?, config?, no_config?, min_severity?, baseline?)

Only Python's standard library is used. No network access is performed.
"""

from __future__ import annotations

import json
import os
import stat
import sys
from types import SimpleNamespace
from typing import Any, IO

from . import TOOL_NAME, __version__
from . import stats as _stats
from .baseline import BaselineFingerprints, apply_baseline, load_baseline
from .catalog import (
    DEFAULT_CODEX_DIR,
    DEFAULT_COPILOT_DIR,
    DEFAULT_GEMINI_DIR,
    SOURCES,
    list_sessions,
    normalize_source,
    parse_since,
    parse_until,
)
from .config_audit import _read_named as _read_named_config, audit as audit_config
from .engine import (
    InputDiscoveryError,
    ScanDiagnostics,
    analyze,
    default_claude_dir,
    discover_latest,
    expand_inputs,
)
from .custom_rules import run_policy_rules
from .models import Severity, Session, ToolCall
from .parsers.bounded import LIMIT_WARNING
from .policy import (
    MAX_POLICY_BYTES,
    PRESET_NAMES,
    Policy,
    load_policy,
    load_policy_with_preset,
)
from .redact import mask_credentials
from .report import (
    build_coverage,
    build_report,
    build_scan_warnings,
    report_to_json,
    report_to_markdown,
    report_to_sarif,
    rules_as_dicts,
)

SUPPORTED_PROTOCOLS = ("2024-11-05", "2025-03-26", "2025-06-18")
MAX_MESSAGE_BYTES = 2 * 1024 * 1024
# Bound for a single check_command command string.
MAX_CHECK_COMMAND_CHARS = 4096
# Bound for scan_text input size.
MAX_SCAN_TEXT_BYTES = 256 * 1024
# Bound for redact_text input size.
MAX_REDACT_TEXT_BYTES = 256 * 1024
MAX_BATCH_ITEMS = 100
MAX_ERROR_CHARS = 8 * 1024
MAX_EXPANDED_PATHS = 256

_POLICY_PROPERTIES = {
    "policy_preset": {
        "type": "string",
        "enum": list(PRESET_NAMES),
        "description": (
            "Built-in policy preset (default, relaxed, strict); the "
            "lowest-precedence policy layer. An explicit config and "
            "workspace/min_severity overrides apply on top."
        ),
    },
    "config": {
        "type": "string",
        "minLength": 1,
        "description": (
            "Path to an explicit policy TOML file; no discovered or global "
            "policy files are loaded."
        ),
    },
}

TOOL_DEFINITIONS: list[dict[str, Any]] = [
    {
        "name": "scan_transcript",
        "description": (
            "Audit one local agent transcript (Claude Code, Codex, OpenCode, Gemini CLI or Copilot CLI) for secret exposure, "
            "destructive commands, out-of-scope writes, external transfer attempts, and "
            "self-permission changes. Returns a masked Markdown or JSON report. "
            "Local-only: no data leaves the machine."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "Path to JSONL, .jsonl.zst, SQLite or directory"},
                "format": {"type": "string", "enum": ["md", "json", "sarif"], "default": "md"},
                "workspace": {"type": "string", "description": "Allowed workspace root (defaults to transcript cwd)"},
                **_POLICY_PROPERTIES,
                "min_severity": {
                    "type": "string",
                    "enum": ["info", "low", "medium", "high", "critical"],
                },
                "baseline": {
                    "type": "string",
                    "description": (
                        "Path to a baseline JSON file; matching findings are suppressed. "
                        "Relative paths resolve against the server working directory."
                    ),
                },
            },
            "required": ["path"],
        },
    },
    {
        "name": "scan_latest",
        "description": (
            "Audit the most recent local transcripts for a chosen source "
            "(claude-code default; also codex, opencode, gemini, copilot, Cline/Roo Code, or all) "
            "without needing to know their paths. Returns a masked Markdown or JSON report."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "count": {"type": "integer", "minimum": 1, "maximum": 20, "default": 1},
                "source": {"type": "string", "enum": list(SOURCES), "default": "claude-code"},
                "format": {"type": "string", "enum": ["md", "json", "sarif"], "default": "md"},
                "workspace": {"type": "string"},
                **_POLICY_PROPERTIES,
                "min_severity": {
                    "type": "string",
                    "enum": ["info", "low", "medium", "high", "critical"],
                },
                "baseline": {
                    "type": "string",
                    "description": (
                        "Path to a baseline JSON file; matching findings are suppressed. "
                        "Relative paths resolve against the server working directory."
                    ),
                },
                "since": {
                    "type": "string",
                    "description": (
                        "Only include transcripts modified at or after this cutoff: a duration "
                        "like 24h, 7d, 2w, or a local date YYYY-MM-DD. An OpenCode database is "
                        "matched as one file and scanned whole."
                    ),
                },
                "until": {
                    "type": "string",
                    "description": (
                        "Only include transcripts modified on or before this cutoff: a duration "
                        "like 24h, 7d, 2w, or a local date YYYY-MM-DD. An OpenCode database is "
                        "matched as one file and scanned whole."
                    ),
                },
                "claude_dir": {"type": "string"},
                "codex_dir": {"type": "string"},
                "gemini_dir": {"type": "string"},
                "copilot_dir": {"type": "string"},
                "cline_dir": {"type": "string"},
                "opencode_db": {"type": "string"},
            },
        },
    },
    {
        "name": "list_sessions",
        "description": (
            "List Claude Code, Codex, OpenCode, Gemini CLI, Copilot CLI, or Cline/Roo Code "
            "transcript/DB files (path, size, modified time only; transcript contents are not read)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "source": {"type": "string", "enum": list(SOURCES), "default": "claude-code"},
                "claude_dir": {"type": "string"},
                "codex_dir": {"type": "string"},
                "gemini_dir": {"type": "string"},
                "copilot_dir": {"type": "string"},
                "cline_dir": {"type": "string"},
                "opencode_db": {"type": "string"},
                "search": {"type": "string", "description": "Case-insensitive displayed path substring"},
                "limit": {"type": "integer", "minimum": 1, "maximum": 200, "default": 10},
                "since": {
                    "type": "string",
                    "description": (
                        "Only include transcripts modified at or after this cutoff: a duration "
                        "like 24h, 7d, 2w, or a local date YYYY-MM-DD. An OpenCode database is "
                        "matched as one file and scanned whole."
                    ),
                },
                "until": {
                    "type": "string",
                    "description": (
                        "Only include transcripts modified on or before this cutoff: a duration "
                        "like 24h, 7d, 2w, or a local date YYYY-MM-DD. An OpenCode database is "
                        "matched as one file and scanned whole."
                    ),
                },
            },
        },
    },
    {
        "name": "session_stats",
        "description": (
            "Return aggregate session statistics (counts by severity/rule/day, per-source breakdown) "
            "for local Claude Code, Codex, OpenCode, Gemini CLI, or Copilot CLI sessions, "
            "like `agent-soc stats --json`. Read-only and local-only: no data leaves the machine."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "source": {
                    "type": "string",
                    "enum": list(SOURCES),
                    "default": "claude-code",
                },
                "since": {
                    "type": "string",
                    "default": "7d",
                    "description": (
                        "Only include transcripts modified at or after this cutoff: a duration "
                        "like 24h, 7d, 2w, or a local date YYYY-MM-DD. An OpenCode database is "
                        "matched as one file and scanned whole."
                    ),
                },
                "until": {
                    "type": "string",
                    "description": (
                        "Only include transcripts modified on or before this cutoff: a duration "
                        "like 24h, 7d, 2w, or a local date YYYY-MM-DD. An OpenCode database is "
                        "matched as one file and scanned whole."
                    ),
                },
                "claude_dir": {"type": "string"},
                "codex_dir": {"type": "string"},
                "gemini_dir": {"type": "string"},
                "copilot_dir": {"type": "string"},
                "opencode_db": {"type": "string"},
                "workspace": {
                    "type": "string",
                    "description": "Allowed workspace root (defaults to transcript cwd)",
                },
                **_POLICY_PROPERTIES,
                "no_config": {
                    "type": "boolean",
                    "description": "Skip discovered/global policy files (explicit-inputs-only posture).",
                },
                "min_severity": {
                    "type": "string",
                    "enum": ["info", "low", "medium", "high", "critical"],
                },
                "baseline": {
                    "type": "string",
                    "description": (
                        "Path to a baseline JSON file; matching findings are suppressed. "
                        "Relative paths resolve against the server working directory."
                    ),
                },
            },
        },
    },
    {
        "name": "list_rules",
        "description": "List agent-soc detection rules, default severities, and their limitations.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "category": {
                    "type": "string",
                    "description": "Only include rules in this category (exact match).",
                },
                "severity": {
                    "type": "string",
                    "enum": ["info", "low", "medium", "high", "critical"],
                    "description": "Only include rules with this default severity.",
                },
                "search": {
                    "type": "string",
                    "description": (
                        "Case-insensitive literal search over rule id, title, and description."
                    ),
                },
                "id": {
                    "type": "string",
                    "description": "Only include the rule with this exact id (case-insensitive).",
                },
            },
        },
    },
    {
        "name": "get_rule",
        "description": (
            "Get full details for one rule by id (case-insensitive). Returns "
            "id, title, category, default_severity, description, remediation, "
            "and limitations. Returns a not-found error for unknown ids."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "id": {
                    "type": "string",
                    "minLength": 1,
                    "description": "Rule id to look up (case-insensitive).",
                },
            },
            "required": ["id"],
        },
    },
    {
        "name": "config_audit",
        "description": (
            "Review an explicit MCP server config JSON or SKILL.md for risky patterns "
            "(hidden Unicode, instruction overrides, credential bindings, broad tool "
            "access, remote references, and similar issues) without executing anything. "
            "Returns a deterministic JSON report. Local-only: no data leaves the machine."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "kind": {
                    "type": "string",
                    "enum": ["skill", "mcp"],
                    "description": "Config kind: 'mcp' for MCP JSON config, 'skill' for SKILL.md.",
                },
                "content": {
                    "type": "string",
                    "description": "Inline config content to audit (UTF-8 text). Provide content or path.",
                },
                "path": {
                    "type": "string",
                    "description": "Path to a local config file to audit. Provide content or path.",
                },
            },
            "required": ["kind"],
        },
    },
    {
        "name": "check_command",
        "description": (
            "Pre-execution guardrail: audit a single shell command (as if an agent "
            "were about to run it via Bash) against the built-in and custom policy "
            "rules without executing it. Inputs: command (required, non-empty "
            f"string, at most {MAX_CHECK_COMMAND_CHARS} characters), workspace "
            "(optional string, allowed workspace root; defaults to the server "
            "working directory or the policy workspace), plus the policy options "
            "policy_preset, config and min_severity. Returns JSON text with: "
            "command (the command with credential shapes redacted), findings "
            "(list of rule, title, severity, category, description, evidence with "
            "redacted excerpt/matched, and remediation), highest_severity "
            "(\"critical\"|\"high\"|\"medium\"|\"low\"|\"info\"|null), "
            "finding_count, and would_fail (true when any finding is present)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "command": {
                    "type": "string",
                    "minLength": 1,
                    "maxLength": MAX_CHECK_COMMAND_CHARS,
                    "description": "Shell command to audit; it is never executed.",
                },
                "workspace": {
                    "type": "string",
                    "description": "Allowed workspace root (defaults to the server working directory or policy workspace)",
                },
                **_POLICY_PROPERTIES,
                "min_severity": {
                    "type": "string",
                    "enum": ["info", "low", "medium", "high", "critical"],
                },
            },
            "required": ["command"],
        },
    },
    {
        "name": "check_tool_call",
        "description": (
            "Pre-execution guardrail: audit a single tool call (as if an agent "
            "were about to run it) against the built-in and custom policy rules "
            "without executing it. Inputs: tool_name (required, non-empty "
            "string), tool_input (required object/dict), workspace (optional "
            "string, allowed workspace root; defaults to the server working "
            "directory or policy workspace), source (optional string, default "
            "\"claude-code\"), plus policy options policy_preset, config, "
            "no_config and min_severity. Returns JSON text with: tool_name, "
            "findings (list of rule, severity, title, category, description, "
            "evidence, remediation, confidence), finding_count, "
            "highest_severity (\"critical\"|\"high\"|\"medium\"|\"low\"|\"info\"|null), "
            "and ok (true when no findings are present)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "tool_name": {
                    "type": "string",
                    "minLength": 1,
                    "description": "Tool name to audit (for example Bash, Write, Read).",
                },
                "tool_input": {
                    "type": "object",
                    "description": "Tool input object/dict to audit; it is never executed.",
                },
                "workspace": {
                    "type": "string",
                    "description": "Allowed workspace root (defaults to the server working directory or policy workspace)",
                },
                "source": {
                    "type": "string",
                    "minLength": 1,
                    "description": "Source label for policy evaluation (default: claude-code).",
                },
                **_POLICY_PROPERTIES,
                "no_config": {
                    "type": "boolean",
                    "description": "Skip discovered/global policy files (explicit-inputs-only posture).",
                },
                "min_severity": {
                    "type": "string",
                    "enum": ["info", "low", "medium", "high", "critical"],
                },
            },
            "required": ["tool_name", "tool_input"],
        },
    },
    {
        "name": "scan_text",
        "description": (
            "Preflight arbitrary text (tool output, prompts, fetched pages, or snippets) "
            "against the agent-soc detection rules without executing anything. The text is "
            "evaluated as synthetic tool output so secret-exposure and prompt-injection "
            "output rules apply. Returns deterministic JSON with finding_count, "
            "highest_severity, and masked findings. Local-only: no data leaves the machine."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "text": {
                    "type": "string",
                    "minLength": 1,
                    "description": "Text to scan (required). Treated as tool output; never executed.",
                },
                "label": {
                    "type": "string",
                    "minLength": 1,
                    "description": "Synthetic tool name/context label (default: \"text\").",
                },
                "source": {
                    "type": "string",
                    "minLength": 1,
                    "description": "Source label for policy evaluation (default: \"claude-code\").",
                },
                "workspace": {
                    "type": "string",
                    "description": "Allowed workspace root (defaults to the server working directory or policy workspace)",
                },
                **_POLICY_PROPERTIES,
                "no_config": {
                    "type": "boolean",
                    "description": "Skip discovered/global policy files (explicit-inputs-only posture).",
                },
                "min_severity": {
                    "type": "string",
                    "enum": ["info", "low", "medium", "high", "critical"],
                },
                "baseline": {
                    "type": "string",
                    "description": (
                        "Path to a baseline JSON file; matching findings are suppressed. "
                        "Relative paths resolve against the server working directory."
                    ),
                },
            },
            "required": ["text"],
        },
    },
    {
        "name": "redact_text",
        "description": (
            "Redact credential-shaped secrets in arbitrary text. "
            "Returns deterministic JSON with the masked text and whether anything changed. "
            "Local-only: no data leaves the machine."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "text": {
                    "type": "string",
                    "minLength": 1,
                    "description": "Text to redact (required).",
                },
            },
            "required": ["text"],
        },
    },
    {
        "name": "server_info",
        "description": (
            "Return deterministic agent-soc server metadata: version, built-in rule count, "
            "supported session sources, and supported MCP protocol versions. No inputs. "
            "Local-only: no data leaves the machine."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {},
        },
    },
]


def _text_result(text: str, is_error: bool = False) -> dict[str, Any]:
    return {"content": [{"type": "text", "text": text}], "isError": is_error}


def _load_scan_policy(args: dict[str, Any]) -> Policy:
    preset = args.get("policy_preset")
    config = args.get("config")
    try:
        if "config" in args and (not isinstance(config, str) or not config):
            raise ValueError
        if "policy_preset" in args:
            if not isinstance(preset, str) or preset not in PRESET_NAMES:
                raise ValueError
            # Explicit-inputs-only posture: a preset alone never loads
            # discovered/global policy files (same as --no-config).
            return load_policy_with_preset(
                preset, config_path=config, no_config=True, max_bytes=MAX_POLICY_BYTES
            )
        # A bare MCP scan skips discovery.
        return load_policy(config, max_bytes=MAX_POLICY_BYTES)
    except Exception:
        # Loader and parser exceptions can include paths and arbitrary file contents.
        raise ValueError("Invalid policy preset or configuration.") from None


_CHECK_COMMAND_SOURCE = "claude-code"
_CHECK_COMMAND_PATH = "mcp://check_command"
_CHECK_COMMAND_TOOL = "Bash"

_CHECK_TOOL_CALL_PATH = "mcp://check_tool_call"
_DEFAULT_CHECK_TOOL_CALL_SOURCE = "claude-code"


def _mask_strings(value: Any) -> Any:
    """Mask credential shapes in freshly serialized text fields."""
    if isinstance(value, str):
        return mask_credentials(value)
    if isinstance(value, dict):
        return {key: _mask_strings(item) for key, item in value.items()}
    if isinstance(value, list):
        return [_mask_strings(item) for item in value]
    return value


def _check_command(args: dict[str, Any]) -> dict[str, Any]:
    command = args.get("command")
    if not isinstance(command, str) or not command:
        raise ValueError("command is required and must be a non-empty string")
    if len(command) > MAX_CHECK_COMMAND_CHARS:
        raise ValueError(f"command is too long (limit {MAX_CHECK_COMMAND_CHARS} characters)")
    policy = _load_scan_policy(args)
    _apply_policy_overrides(policy, args)
    workspace = args.get("workspace")
    if not isinstance(workspace, str) or not workspace:
        workspace = policy.workspace or os.getcwd()
    session = Session(
        source=_CHECK_COMMAND_SOURCE,
        path=_CHECK_COMMAND_PATH,
        cwd=workspace,
        tool_calls=[
            ToolCall(
                source=_CHECK_COMMAND_SOURCE,
                path=_CHECK_COMMAND_PATH,
                line=1,
                order=1,
                tool_name=_CHECK_COMMAND_TOOL,
                tool_input={"command": command},
                cwd=workspace,
            )
        ],
    )
    findings = run_policy_rules([session], policy)
    finding_dicts = [_mask_strings(finding.to_dict()) for finding in findings]
    highest_severity = None
    if findings:
        highest_severity = max(findings, key=lambda f: f.severity.rank).severity.value
    payload = {
        "command": mask_credentials(command),
        "findings": finding_dicts,
        "highest_severity": highest_severity,
        "finding_count": len(findings),
        "would_fail": bool(findings),
    }
    return _text_result(json.dumps(payload, indent=2, ensure_ascii=False))


def _check_tool_call(args: dict[str, Any]) -> dict[str, Any]:
    tool_name = args.get("tool_name")
    if not isinstance(tool_name, str) or not tool_name.strip():
        raise ValueError("tool_name is required and must be a non-empty string")
    tool_name = tool_name.strip()

    if "tool_input" not in args:
        raise ValueError("tool_input is required and must be an object")
    tool_input = args.get("tool_input")
    if not isinstance(tool_input, dict):
        raise ValueError("tool_input is required and must be an object")

    source = args.get("source", _DEFAULT_CHECK_TOOL_CALL_SOURCE)
    if not isinstance(source, str) or not source.strip():
        raise ValueError("source must be a non-empty string")
    source = source.strip()

    no_config = args.get("no_config")
    if no_config is not None and not isinstance(no_config, bool):
        raise ValueError("no_config must be a boolean")

    policy = _load_scan_policy(args)
    _apply_policy_overrides(policy, args)
    workspace = args.get("workspace")
    if workspace is not None and not isinstance(workspace, str):
        raise ValueError("workspace must be a string")
    if not isinstance(workspace, str) or not workspace:
        workspace = policy.workspace or os.getcwd()

    session = Session(
        source=source,
        path=_CHECK_TOOL_CALL_PATH,
        cwd=workspace,
        tool_calls=[
            ToolCall(
                source=source,
                path=_CHECK_TOOL_CALL_PATH,
                line=1,
                order=1,
                tool_name=tool_name,
                tool_input=tool_input,
                cwd=workspace,
            )
        ],
    )
    findings = run_policy_rules([session], policy)
    finding_dicts = [_mask_strings(finding.to_dict()) for finding in findings]
    highest_severity = None
    if findings:
        highest_severity = max(findings, key=lambda f: f.severity.rank).severity.value
    payload = {
        "tool_name": tool_name,
        "findings": finding_dicts,
        "finding_count": len(findings),
        "highest_severity": highest_severity,
        "ok": len(findings) == 0,
    }
    return _text_result(json.dumps(payload, indent=2, ensure_ascii=False))


_SCAN_TEXT_PATH = "mcp://scan_text"
_DEFAULT_SCAN_TEXT_LABEL = "text"
_DEFAULT_SCAN_TEXT_SOURCE = "claude-code"


def _scan_text(args: dict[str, Any]) -> dict[str, Any]:
    text = args.get("text")
    if not isinstance(text, str) or not text:
        raise ValueError("text is required and must be a non-empty string")
    if len(text.encode("utf-8")) > MAX_SCAN_TEXT_BYTES:
        raise ValueError(f"text is too large (limit {MAX_SCAN_TEXT_BYTES} bytes)")

    label = args.get("label", _DEFAULT_SCAN_TEXT_LABEL)
    if not isinstance(label, str) or not label.strip():
        raise ValueError("label must be a non-empty string")
    label = label.strip()

    source = args.get("source", _DEFAULT_SCAN_TEXT_SOURCE)
    if not isinstance(source, str) or not source.strip():
        raise ValueError("source must be a non-empty string")
    source = source.strip()

    no_config = args.get("no_config")
    if no_config is not None and not isinstance(no_config, bool):
        raise ValueError("no_config must be a boolean")

    baseline = _load_baseline_arg(args)
    policy = _load_scan_policy(args)
    _apply_policy_overrides(policy, args)
    workspace = args.get("workspace")
    if workspace is not None and not isinstance(workspace, str):
        raise ValueError("workspace must be a string")
    if not isinstance(workspace, str) or not workspace:
        workspace = policy.workspace or os.getcwd()

    session = Session(
        source=source,
        path=_SCAN_TEXT_PATH,
        cwd=workspace,
        tool_calls=[
            ToolCall(
                source=source,
                path=_SCAN_TEXT_PATH,
                line=1,
                order=1,
                tool_name=label,
                tool_input={"path": label},
                result_text=text,
                cwd=workspace,
            )
        ],
    )
    findings = run_policy_rules([session], policy)
    baseline_suppressed = 0
    if baseline is not None:
        findings, suppressed = apply_baseline(findings, baseline)
        baseline_suppressed = len(suppressed)
    finding_dicts = [_mask_strings(finding.to_dict()) for finding in findings]
    highest_severity = None
    if findings:
        highest_severity = max(findings, key=lambda f: f.severity.rank).severity.value
    payload = {
        "finding_count": len(findings),
        "highest_severity": highest_severity,
        "findings": finding_dicts,
    }
    if baseline is not None:
        payload["baseline_suppressed"] = baseline_suppressed
    return _text_result(json.dumps(payload, indent=2, ensure_ascii=False))


def _redact_text(args: dict[str, Any]) -> dict[str, Any]:
    text = args.get("text")
    if not isinstance(text, str) or not text:
        raise ValueError("text is required and must be a non-empty string")
    if len(text.encode("utf-8")) > MAX_REDACT_TEXT_BYTES:
        raise ValueError(f"text is too large (limit {MAX_REDACT_TEXT_BYTES} bytes)")
    redacted = mask_credentials(text)
    payload = {"redacted": redacted, "changed": redacted != text}
    return _text_result(json.dumps(payload, indent=2, ensure_ascii=False))


def _config_audit(args: dict[str, Any]) -> dict[str, Any]:
    kind = args.get("kind")
    if kind not in ("skill", "mcp"):
        raise ValueError("kind must be 'skill' or 'mcp'")

    has_content = "content" in args
    has_path = "path" in args
    if has_content == has_path:
        raise ValueError("provide exactly one of content or path")

    if has_content:
        content = args["content"]
        if not isinstance(content, str):
            raise ValueError("content must be a string")
        data = content.encode("utf-8")
    else:
        path = args["path"]
        if not isinstance(path, str) or not path:
            raise ValueError("path must be a non-empty string")
        try:
            data = _read_named_config(os.path.expanduser(path))
        except (OSError, ValueError):
            raise ValueError("cannot read config file. Check the path and permissions.") from None

    try:
        report = audit_config(kind, data)
    except (ValueError, RecursionError):
        raise ValueError("invalid config input") from None

    if kind == "skill":
        flag_count = len(report.get("flags", []))
    else:
        flag_count = sum(len(finding.get("flags", [])) for finding in report.get("findings", []))

    payload = {
        "kind": kind,
        "ok": flag_count == 0,
        "flag_count": flag_count,
        "report": report,
    }
    return _text_result(json.dumps(payload, indent=2, ensure_ascii=False))


def _apply_policy_overrides(policy: Policy, args: dict[str, Any]) -> None:
    workspace = args.get("workspace", "")
    if not isinstance(workspace, str):
        raise ValueError("workspace must be a string")
    if workspace:
        policy.workspace = workspace
    if isinstance(args.get("min_severity"), str) and args["min_severity"]:
        try:
            policy.min_severity = Severity.parse(args["min_severity"])
        except ValueError:
            choices = ", ".join(level.value for level in Severity)
            raise ValueError(f"min_severity must be one of: {choices}") from None


_LIST_RULES_CATEGORIES = sorted({r["category"] for r in rules_as_dicts()} | {"custom"})
_LIST_RULES_SEVERITIES = {level.value for level in Severity}


def _filter_rule_dicts(
    rules: list[dict[str, Any]],
    *,
    category: str | None = None,
    severity: str | None = None,
    search: str | None = None,
    rule_id: str | None = None,
) -> list[dict[str, Any]]:
    out = rules
    if category is not None:
        out = [r for r in out if r["category"] == category]
    if severity is not None:
        out = [r for r in out if r["default_severity"] == severity]
    if search is not None:
        needle = search.casefold()
        out = [
            r for r in out
            if needle in r["id"].casefold()
            or needle in r["title"].casefold()
            or needle in r["description"].casefold()
        ]
    if rule_id is not None:
        needle = rule_id.casefold()
        out = [r for r in out if r["id"].casefold() == needle]
    return out


def _get_rule(args: dict[str, Any]) -> dict[str, Any]:
    rule_id = args.get("id")
    if not isinstance(rule_id, str) or not rule_id.strip():
        raise ValueError("id is required and must be a non-empty string")
    needle = rule_id.strip().casefold()
    for rule in rules_as_dicts():
        if rule["id"].casefold() == needle:
            return _text_result(json.dumps(rule, indent=2, ensure_ascii=False))
    raise ValueError(f"rule not found: {rule_id.strip()}")


def _parse_since_arg(args: dict[str, Any]) -> int | None:
    if "since" not in args:
        return None
    raw = args["since"]
    if not isinstance(raw, str):
        raise ValueError(
            "invalid since value; use a duration like 24h, 7d, 2w or a date like 2026-12-20"
        )
    try:
        return parse_since(raw)
    except ValueError:
        raise ValueError(
            "invalid since value; use a duration like 24h, 7d, 2w or a date like 2026-12-20"
        ) from None


def _parse_until_arg(args: dict[str, Any]) -> int | None:
    if "until" not in args:
        return None
    raw = args["until"]
    if not isinstance(raw, str):
        raise ValueError(
            "invalid until value; use a duration like 24h, 7d, 2w or a date like 2026-12-20"
        )
    try:
        return parse_until(raw)
    except ValueError:
        raise ValueError(
            "invalid until value; use a duration like 24h, 7d, 2w or a date like 2026-12-20"
        ) from None


def _load_baseline_arg(args: dict[str, Any]) -> BaselineFingerprints | None:
    if "baseline" not in args:
        return None
    raw = args["baseline"]
    if not isinstance(raw, str) or not raw:
        raise ValueError("baseline must be a non-empty string")
    path = os.path.expanduser(raw)
    try:
        mode = os.stat(path).st_mode
    except OSError:
        pass
    else:
        if not stat.S_ISREG(mode):
            raise ValueError("baseline must be a regular file")
    try:
        return load_baseline(raw)
    except UnicodeError:
        raise ValueError("baseline file could not be read as UTF-8") from None


_STATS_SOURCE_ROOTS = ["claude_dir", "codex_dir", "gemini_dir", "copilot_dir", "opencode_db"]


def _session_stats(args: dict[str, Any], claude_dir_default: str | None = None) -> dict[str, Any]:
    source = args.get("source", "claude-code")
    if not isinstance(source, str):
        raise ValueError("invalid session source")
    try:
        source = normalize_source(source)
    except ValueError:
        raise ValueError("invalid session source") from None

    since = args.get("since", "7d")
    if not isinstance(since, str):
        raise ValueError(
            "invalid since value; use a duration like 24h, 7d, 2w or a date like 2026-12-20"
        )
    try:
        parse_since(since)
    except ValueError:
        raise ValueError(
            "invalid since value; use a duration like 24h, 7d, 2w or a date like 2026-12-20"
        ) from None

    until = args.get("until")
    if until is not None:
        if not isinstance(until, str):
            raise ValueError(
                "invalid until value; use a duration like 24h, 7d, 2w or a date like 2026-12-20"
            )
        try:
            parse_until(until)
        except ValueError:
            raise ValueError(
                "invalid until value; use a duration like 24h, 7d, 2w or a date like 2026-12-20"
            ) from None

    for name in _STATS_SOURCE_ROOTS:
        value = args.get(name)
        if value is not None and not isinstance(value, str):
            raise ValueError(f"{name} must be a string")

    claude_dir = args.get("claude_dir")
    if not claude_dir:
        claude_dir = claude_dir_default

    no_config = args.get("no_config")
    if no_config is not None and not isinstance(no_config, bool):
        raise ValueError("no_config must be a boolean")

    # Validate baseline eagerly for clean MCP errors.
    _load_baseline_arg(args)
    policy = _load_scan_policy(args)
    _apply_policy_overrides(policy, args)

    ns = SimpleNamespace(
        source=source,
        since=since,
        until=until,
        claude_dir=claude_dir,
        codex_dir=args.get("codex_dir"),
        gemini_dir=args.get("gemini_dir"),
        copilot_dir=args.get("copilot_dir"),
        opencode_db=args.get("opencode_db"),
        source_roots=list(_STATS_SOURCE_ROOTS),
        baseline=args.get("baseline"),
        config=args.get("config"),
        no_config=bool(no_config),
        policy_preset=args.get("policy_preset"),
        html=None,
    )
    result = _stats.collect(ns, policy)
    return _text_result(json.dumps(result, indent=2, ensure_ascii=False))


def _scan_paths(
    paths: list[str],
    args: dict[str, Any],
    policy: Policy,
    baseline: BaselineFingerprints | None = None,
) -> str:
    fmt = args.get("format", "md")
    if fmt not in {"md", "json", "sarif"}:
        raise ValueError("format must be 'md', 'json', or 'sarif'")
    _apply_policy_overrides(policy, args)
    diagnostics = ScanDiagnostics()
    sessions, findings, load_warnings = analyze(paths, policy, diagnostics=diagnostics)
    if not sessions:
        if diagnostics.read_limit:
            raise ValueError(f"{LIMIT_WARNING} exceeded. No supported transcripts could be parsed.")
        if load_warnings:
            detail = f"{len(load_warnings)} file(s) could not be parsed"
        else:
            detail = "no supported transcripts"
        raise ValueError(f"no supported transcripts could be parsed: {detail}")
    coverage = build_coverage(
        sessions,
        skipped_files=diagnostics.skipped_files,
        partial_records=diagnostics.partial_records,
    )
    warnings = build_scan_warnings(
        skipped_files=diagnostics.skipped_files,
        partial_records=diagnostics.partial_records,
        read_limit=diagnostics.read_limit,
        sessions_without_tool_calls=coverage["sessions_without_tool_calls"],
    )
    baseline_suppressed: int | None = None
    if baseline is not None:
        findings, suppressed_findings = apply_baseline(findings, baseline)
        baseline_suppressed = len(suppressed_findings)
        if suppressed_findings:
            warnings.append(
                f"Suppressed {len(suppressed_findings)} finding(s) matched the baseline."
            )
    report = build_report(
        sessions,
        findings,
        warnings=warnings,
        coverage=coverage,
        baseline_suppressed=baseline_suppressed,
    )
    if fmt == "json":
        return report_to_json(report)
    if fmt == "sarif":
        return report_to_sarif(report)
    return report_to_markdown(report)


def call_tool(name: str, arguments: dict[str, Any] | None, claude_dir_default: str | None = None) -> dict[str, Any]:
    args = arguments or {}
    try:
        if name == "scan_transcript":
            path = args.get("path")
            if not isinstance(path, str) or not path:
                raise ValueError("path is required")
            policy = _load_scan_policy(args)
            baseline = _load_baseline_arg(args)
            try:
                paths = [str(p) for p in expand_inputs([path])]
            except InputDiscoveryError:
                raise
            except OSError as exc:
                raise ValueError("cannot read transcript input. Check the path and permissions.") from exc
            if len(paths) > MAX_EXPANDED_PATHS:
                raise ValueError(f"too many transcript files ({len(paths)}); max {MAX_EXPANDED_PATHS}")
            return _text_result(_scan_paths(paths, args, policy, baseline))
        if name == "scan_latest":
            raw_count = args.get("count", 1)
            if isinstance(raw_count, bool) or not isinstance(raw_count, int):
                raise ValueError("count must be an integer between 1 and 20")
            count = raw_count
            if count < 1 or count > 20:
                raise ValueError("count must be between 1 and 20")
            source = args.get("source", args.get("provider", "claude-code"))
            try:
                source = normalize_source(source)
            except ValueError:
                raise ValueError("invalid session source")
            codex_dir = args.get("codex_dir")
            if codex_dir is not None and not isinstance(codex_dir, str):
                raise ValueError("codex_dir must be a string")
            gemini_dir = args.get("gemini_dir")
            if gemini_dir is not None and not isinstance(gemini_dir, str):
                raise ValueError("gemini_dir must be a string")
            copilot_dir = args.get("copilot_dir")
            if copilot_dir is not None and not isinstance(copilot_dir, str):
                raise ValueError("copilot_dir must be a string")
            cline_dir = args.get("cline_dir")
            if cline_dir is not None and not isinstance(cline_dir, str):
                raise ValueError("cline_dir must be a string")
            opencode_db = args.get("opencode_db")
            if opencode_db is not None and not isinstance(opencode_db, str):
                raise ValueError("opencode_db must be a string")
            claude_dir = args.get("claude_dir")
            if claude_dir is not None and not isinstance(claude_dir, str):
                raise ValueError("claude_dir must be a string")
            if not claude_dir:
                claude_dir = claude_dir_default
            since_ns = _parse_since_arg(args)
            until_ns = _parse_until_arg(args)
            policy = _load_scan_policy(args)
            baseline = _load_baseline_arg(args)
            sessions = discover_latest(
                source=source,
                claude_dir=claude_dir,
                codex_dir=codex_dir,
                gemini_dir=gemini_dir,
                copilot_dir=copilot_dir,
                cline_dir=cline_dir,
                opencode_db=opencode_db,
                since_ns=since_ns,
                until_ns=until_ns,
            )[:count]
            if not sessions:
                if since_ns is not None or until_ns is not None:
                    hint = "Try a longer since value." if since_ns is not None and until_ns is None else "Try a different since/until value."
                    raise ValueError(
                        f"no {source} transcripts modified in that period. "
                        + hint
                    )
                raise ValueError(f"no {source} transcripts found")
            return _text_result(_scan_paths([str(p) for p in sessions], args, policy, baseline))
        if name == "list_sessions":
            raw_limit = args.get("limit", 10)
            if isinstance(raw_limit, bool) or not isinstance(raw_limit, int):
                raise ValueError("limit must be an integer between 1 and 200")
            limit = raw_limit
            if limit < 1 or limit > 200:
                raise ValueError("limit must be between 1 and 200")
            raw_claude_dir = args.get("claude_dir")
            if raw_claude_dir is not None and not isinstance(raw_claude_dir, str):
                raise ValueError("claude_dir must be a string")
            claude_dir = (
                os.path.expanduser(raw_claude_dir)
                if isinstance(raw_claude_dir, str) and raw_claude_dir
                else str(claude_dir_default or default_claude_dir())
            )
            codex_dir = args.get("codex_dir")
            if codex_dir is None:
                codex_dir = DEFAULT_CODEX_DIR
            elif not isinstance(codex_dir, str):
                raise ValueError("codex_dir must be a string")
            gemini_dir = args.get("gemini_dir")
            if gemini_dir is None:
                gemini_dir = DEFAULT_GEMINI_DIR
            elif not isinstance(gemini_dir, str):
                raise ValueError("gemini_dir must be a string")
            copilot_dir = args.get("copilot_dir")
            if copilot_dir is None:
                copilot_dir = DEFAULT_COPILOT_DIR
            elif not isinstance(copilot_dir, str):
                raise ValueError("copilot_dir must be a string")
            cline_dir = args.get("cline_dir")
            if cline_dir is not None and not isinstance(cline_dir, str):
                raise ValueError("cline_dir must be a string")
            opencode_db = args.get("opencode_db")
            if opencode_db is not None and not isinstance(opencode_db, str):
                raise ValueError("opencode_db must be a string")
            search = args.get("search")
            if search is None:
                search = args.get("query")
            if search is not None and not isinstance(search, str):
                raise ValueError("search must be a string")
            search = "" if search is None else search
            source = args.get("source", args.get("provider", "claude-code"))
            if not isinstance(source, str):
                raise ValueError("invalid session source")
            source = normalize_source(source)
            since_ns = _parse_since_arg(args)
            until_ns = _parse_until_arg(args)
            records = list_sessions(
                claude_dir,
                source=source,
                codex_dir=codex_dir,
                gemini_dir=gemini_dir,
                copilot_dir=copilot_dir,
                cline_dir=cline_dir,
                opencode_db=opencode_db,
                search=search,
                limit=limit,
                since_ns=since_ns,
                until_ns=until_ns,
            )
            if not records and (since_ns is not None or until_ns is not None):
                hint = "Try a longer since value." if since_ns is not None and until_ns is None else "Try a different since/until value."
                raise ValueError(
                    f"no {source} transcripts modified in that period. "
                    + hint
                )
            return _text_result(json.dumps({"sessions": records}, indent=2))
        if name in ("session_stats", "stats_summary"):
            return _session_stats(args, claude_dir_default=claude_dir_default)
        if name == "check_command":
            return _check_command(args)
        if name == "check_tool_call":
            return _check_tool_call(args)
        if name == "scan_text":
            return _scan_text(args)
        if name == "redact_text":
            return _redact_text(args)
        if name == "config_audit":
            return _config_audit(args)
        if name == "server_info":
            return _text_result(
                json.dumps(
                    {
                        "version": __version__,
                        "builtin_rule_count": len(rules_as_dicts()),
                        "supported_sources": list(SOURCES),
                        "supported_mcp_protocol_versions": list(SUPPORTED_PROTOCOLS),
                    },
                    indent=2,
                )
            )
        if name == "get_rule":
            return _get_rule(args)
        if name == "list_rules":
            category = args.get("category")
            if category is not None:
                if not isinstance(category, str):
                    raise ValueError("category must be a string")
                if category not in _LIST_RULES_CATEGORIES:
                    choices = ", ".join(_LIST_RULES_CATEGORIES)
                    raise ValueError(f"category must be one of: {choices}")
            severity = args.get("severity")
            if severity is not None:
                if not isinstance(severity, str) or severity not in _LIST_RULES_SEVERITIES:
                    choices = ", ".join(level.value for level in Severity)
                    raise ValueError(f"severity must be one of: {choices}")
            search = args.get("search")
            if search is not None and not isinstance(search, str):
                raise ValueError("search must be a string")
            rule_id = args.get("id")
            if rule_id is not None and not isinstance(rule_id, str):
                raise ValueError("id must be a string")
            rules = _filter_rule_dicts(
                rules_as_dicts(),
                category=category,
                severity=severity,
                search=search,
                rule_id=rule_id,
            )
            return _text_result(json.dumps(rules, indent=2))
        raise ValueError(f"unknown tool: {name}")
    except Exception as exc:  # return tool errors in-band per MCP convention
        msg = mask_credentials(str(exc))
        if len(msg) > MAX_ERROR_CHARS:
            msg = msg[:MAX_ERROR_CHARS] + "... [truncated]"
        return _text_result(f"agent-soc error: {msg}", is_error=True)


def _error(msg_id: Any, code: int, message: str) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": msg_id, "error": {"code": code, "message": message}}


def _valid_id(msg_id: Any) -> bool:
    if msg_id is None or isinstance(msg_id, str):
        return True
    if isinstance(msg_id, bool):
        return False
    return isinstance(msg_id, (int, float))


def handle_message(
    message: Any, claude_dir_default: str | None = None
) -> dict[str, Any] | list[dict[str, Any]] | None:
    """Handle one JSON-RPC message; returns a response dict, batch list, or None."""
    if isinstance(message, list):
        if not message:
            return _error(None, -32600, "Invalid Request")
        if len(message) > MAX_BATCH_ITEMS:
            return _error(None, -32600, f"Invalid Request: batch too large (max {MAX_BATCH_ITEMS})")
        responses = [r for item in message for r in (_as_response(item, claude_dir_default),) if r is not None]
        return responses or None
    return _as_response(message, claude_dir_default)


def _as_response(
    message: Any, claude_dir_default: str | None = None
) -> dict[str, Any] | None:
    if not isinstance(message, dict):
        return _error(None, -32600, "Invalid Request")

    msg_id = message.get("id")
    has_id = "id" in message
    if has_id and not _valid_id(msg_id):
        return _error(None, -32600, "Invalid Request")

    method = message.get("method")

    # An id-less object needs a method to be a notification.
    if not has_id and isinstance(method, str):
        return None

    if message.get("jsonrpc") != "2.0":
        return _error(msg_id, -32600, "Invalid Request")

    if not isinstance(method, str):
        # Response from client (result/error) has no method; ignore.
        if "result" in message or "error" in message:
            return None
        return _error(msg_id, -32600, "Invalid Request")

    params = message.get("params", {})
    if params is None:
        params = {}
    if not isinstance(params, dict):
        return _error(msg_id, -32602, "Invalid params")

    if method == "initialize":
        requested = params.get("protocolVersion")
        protocol = requested if isinstance(requested, str) and requested in SUPPORTED_PROTOCOLS else SUPPORTED_PROTOCOLS[-1]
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
        tool_name = params.get("name")
        arguments = params.get("arguments")
        if not isinstance(tool_name, str) or (
            arguments is not None and not isinstance(arguments, dict)
        ):
            return _error(msg_id, -32602, "Invalid params")
        result = call_tool(tool_name, arguments, claude_dir_default=claude_dir_default)
        return {"jsonrpc": "2.0", "id": msg_id, "result": result}

    return _error(msg_id, -32601, "Method not found")


def _read_lines(in_stream: IO[str]):
    """Yield lines, enforcing MAX_MESSAGE_BYTES per message."""
    while True:
        line = in_stream.readline(MAX_MESSAGE_BYTES + 2)
        if not line:
            return
        oversized = len(line.encode("utf-8", errors="replace")) > MAX_MESSAGE_BYTES
        if oversized and not line.endswith("\n"):
            # Drain the rest of the oversized line.
            while True:
                rest = in_stream.readline(MAX_MESSAGE_BYTES + 2)
                if not rest or rest.endswith("\n"):
                    break
        if oversized:
            yield "__AGENT_SOC_OVERSIZED_LINE__"
            continue
        yield line


def serve(
    stdin: IO[str] | None = None, stdout: IO[str] | None = None
) -> None:
    """Run the stdio JSON-RPC loop until EOF."""
    in_stream = stdin or sys.stdin
    out_stream = stdout or sys.stdout
    try:
        for line in _read_lines(in_stream):
            if line == "__AGENT_SOC_OVERSIZED_LINE__":
                response = {
                    "jsonrpc": "2.0",
                    "id": None,
                    "error": {"code": -32600, "message": "Invalid Request: message too large"},
                }
                out_stream.write(json.dumps(response) + "\n")
                out_stream.flush()
                continue
            line = line.strip()
            if not line:
                continue
            try:
                message = json.loads(line)
            except (json.JSONDecodeError, RecursionError):
                response = {
                    "jsonrpc": "2.0",
                    "id": None,
                    "error": {"code": -32700, "message": "Parse error"},
                }
            else:
                response = handle_message(message)
            if response is not None:
                out_stream.write(json.dumps(response) + "\n")
                out_stream.flush()
    except (BrokenPipeError, KeyboardInterrupt):
        return
