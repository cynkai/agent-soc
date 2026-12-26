"""GitHub Copilot CLI recordings (session-state/<id>/events.jsonl).

Public sources, copilot-sdk v2.0.16 and copilot-cli v1.0.129:
nodejs/src/generated/session-events.ts for the event schema,
docs/features/streaming-events.md for the order and outcome of tool events,
docs/features/session-persistence.md for storage and journal rotation.
See also github/copilot-cli changelog.md and GitHub Docs
cli-config-dir-reference.md, cli-command-reference.md and hooks-reference.md
for the session root, file layout, tool names and Claude equivalents.
"""

from __future__ import annotations

from pathlib import Path

from ..models import Session
from . import bounded
from .agents import _patch_writes
from .base import CallIndex, ParseError, ParsedCall, retain_output
from .gemini_cli import _decode, _string

_NAMES = {
    "bash": "Bash", "powershell": "Bash", "view": "Read", "create": "Write",
    "edit": "Edit", "grep": "Grep", "rg": "Grep", "glob": "Glob",
    "web_fetch": "WebFetch", "web_search": "WebSearch",
}
_EDITOR = {"view": "Read", "create": "Write", "str_replace": "Edit", "insert": "Edit"}


def _is_event(row):
    return (isinstance(row.get("type"), str) and "parentId" in row
            and isinstance(row.get("data"), dict))


def detect_copilot(path: Path) -> bool:
    if path.suffix != ".jsonl":
        return False
    with path.open("rb") as stream:
        for n, raw in bounded.numbered_lines(stream, []):
            row = _decode(raw)
            if _is_event(row) and row["type"].startswith(("session.", "tool.", "permission.")):
                return True
            if n >= 10 or (row and path.name != "events.jsonl"):
                break
    return False


def _actions(data):
    """The audited actions of one recorded call as (name, arguments) pairs."""
    name, args = _string(data.get("toolName")), data.get("arguments")
    if not name:
        return []
    if _string(data.get("mcpServerName")):
        server = _string(data.get("mcpConfigServerName")) or data["mcpServerName"]
        name = f"mcp__{server}__{_string(data.get('mcpToolName')) or name}"
    elif name == "apply_patch":
        # The patch is a plain string, or a field of an object.
        return [("Write", write) for write in _patch_writes(args)]
    if args is None:
        args = {}
    if not isinstance(args, dict):
        return []
    args = args.copy()
    if name == "str_replace_editor":
        command = _string(args.get("command"))
        if not command:
            return []
        name = _EDITOR.get(command, name)
    name = _NAMES.get(name, name)
    if name in ("Read", "Write", "Edit"):
        for target, field in (("file_path", "path"), ("content", "file_text"),
                              ("new_string", "new_str"), ("old_string", "old_str")):
            if field in args:
                args.setdefault(target, args[field])
    required = {"Bash": "command", "WebFetch": "url", "Read": "file_path",
                "Write": "file_path", "Edit": "file_path"}.get(name)
    return [] if required and not _string(args.get(required)) else [(name, args)]


def _output(data, warn):
    """Keep usable evidence even if another part of the result is damaged."""
    texts = []
    for key, field in (("result", "content"), ("error", "message")):
        if key not in data:
            continue
        obj = data[key]
        if not isinstance(obj, dict):
            warn()
            continue
        texts.append(obj.get(field))
        if key == "result":
            if "detailedContent" in obj:
                texts.append(obj["detailedContent"])
            blocks = obj.get("contents", [])
            if not isinstance(blocks, list):
                warn()
                continue
            for block in blocks:
                if not isinstance(block, dict):
                    warn()
                elif block.get("type") == "text" or "text" in block:
                    texts.append(block.get("text"))
                elif block.get("type") == "shell_exit" and "outputPreview" in block:
                    texts.append(block["outputPreview"])
    if any(not isinstance(text, str) for text in texts):
        warn()
    return "\n".join(dict.fromkeys(filter(_string, texts)))


def copilot(path: Path) -> Session:
    session = Session("copilot", str(path))
    calls = CallIndex()
    groups = {}
    requests = {}
    denied = set()
    typed = set()  # tool calls that the user requested, not the agent

    def warn():
        if len(session.parse_warnings) < 50:
            session.parse_warnings.append(f"line {line}: malformed Copilot record")

    with path.open("rb") as stream:
        for line, raw in bounded.numbered_lines(stream, session.parse_warnings):
            if not raw.strip():
                continue
            row = _decode(raw)
            if not _is_event(row):
                warn()
                continue
            session.event_count += 1
            kind, data, timestamp = row["type"], row["data"], _string(row.get("timestamp"))
            if timestamp:
                session.started_at = session.started_at or timestamp
                session.ended_at = timestamp
            cid = _string(data.get("toolCallId"))
            if kind in ("session.start", "session.resume", "session.journal_link"):
                session.session_id = session.session_id or _string(data.get("sessionId"))
                context = data.get("context")
                if isinstance(context, dict):
                    session.cwd = _string(context.get("cwd")) or session.cwd
            elif kind == "session.context_changed" and not row.get("agentId"):
                session.cwd = _string(data.get("cwd")) or session.cwd
            elif kind == "tool.user_requested":
                if cid:
                    typed.add(cid)
                else:
                    warn()
            elif kind == "tool.execution_start":
                if cid in typed:
                    continue
                actions = _actions(data)
                if not cid or not actions:
                    warn()
                group = []
                for name, args in actions:
                    call = ParsedCall(
                        "copilot", session.path, line, len(session.tool_calls) + 1, name, args,
                        session_id=session.session_id, tool_use_id=cid, timestamp=timestamp,
                        cwd=session.cwd, uuid=_string(row.get("id")), outcome="pending",
                    )
                    session.tool_calls.append(call)
                    group.append(call)
                calls.add(session.session_id, cid, group[0] if group else None)
                if cid in groups:
                    warn()
                    for call in groups[cid] + group:
                        call.invalidate()
                groups[cid] = group
                if cid in denied:
                    for call in group:
                        call.record_status("denied")
            elif kind == "permission.requested":
                request = data.get("permissionRequest")
                rid = _string(data.get("requestId"))
                if rid and isinstance(request, dict):
                    requests[rid] = _string(request.get("toolCallId"))
                else:
                    warn()
            elif kind == "permission.completed":
                result = data.get("result")
                decision = _string(result.get("kind")) if isinstance(result, dict) else None
                cid = cid or requests.pop(_string(data.get("requestId")), None)
                if not decision:
                    warn()
                elif cid and decision.startswith("denied"):
                    # Inactive extensions may request permission before execution_start.
                    denied.add(cid)
                    for call in groups.get(cid, ()):
                        call.record_status("denied")
            elif kind == "tool.execution_complete":
                if cid in typed or data.get("isUserRequested") is True:
                    continue
                success = data.get("success")
                if not cid or not isinstance(success, bool):
                    warn()
                text = _output(data, warn)
                if not calls.get(session.session_id, cid):
                    retain_output(session, session.session_id, line, text)
                    continue
                previous = groups[cid][0]
                if previous.result_line is not None:
                    warn()
                    if previous.result_text != text:
                        retain_output(session, session.session_id, previous.result_line, previous.result_text)
                for call in groups[cid]:
                    call.result_text = text
                    call.result_line = line
                    call.result_timestamp = timestamp
                    if isinstance(success, bool) and call.outcome != "denied":
                        call.record_status("completed" if success else "failed")
    if not session.session_id:
        if not session.event_count:
            raise ParseError("invalid Copilot recording")
        session.parse_warnings.append("incomplete Copilot recording")
    return session
