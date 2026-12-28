"""Cline and Roo Code task transcripts (``api_conversation_history.json``).

Cline (``saoudrizwan.claude-dev``) and its compatible fork Roo Code
(``rooveterinaryinc.roo-cline``) store one Anthropic-style message array per
task in VS Code extension global storage:
``<globalStorage>/<extension-id>/tasks/<task-id>/api_conversation_history.json``.

Messages hold ``text``, ``tool_use`` and ``tool_result`` content blocks. Tool
results are matched to the preceding ``tool_use`` by id, and Cline/Roo tool
names are mapped to agent-soc's canonical tool names so built-in and custom
rules apply to these sessions.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

from ..models import Session
from . import bounded
from .base import CallIndex, ParseError, ParsedCall, parse_timestamp, retain_output
from .gemini_cli import _string

_INVALID = object()
_DETECT_BYTES = 8192
_DETECT_MARKERS = (b'"role"', b'"tool_use"', b'"tool_result"')
_MAX_WARNINGS = 50

_NAMES = {
    "execute_command": "Bash",
    "read_file": "Read",
    "write_to_file": "Write",
    "replace_in_file": "Edit",
    "apply_diff": "Edit",
    "insert_content": "Edit",
    "search_and_replace": "Edit",
    "search_files": "Grep",
    "list_files": "Glob",
    "web_fetch": "WebFetch",
}

_CWD_RE = re.compile(
    r"(?:#\s*VS Code Workspace Directory\s*\n|cwd\s*[:=]\s*)([^\s<>\"']+)"
)
_SEARCH_MARK = re.compile(r"^(?:-{7} SEARCH|<{7} SEARCH)[^\n]*$")
_REPLACE_MARK = re.compile(r"^(?:\+{7} REPLACE|>{7} REPLACE)[^\n]*$")
_SEP_MARK = re.compile(r"^={3,}[^\n]*$")
_ROO_HEADER = re.compile(r"^:?:(?:start_line|end_line):\d+\s*$")


def detect_cline(path: Path) -> bool:
    """Whether a file looks like a Cline/Roo ``api_conversation_history.json``."""
    if path.suffix.lower() != ".json":
        return False
    with path.open("rb") as stream:
        raw = stream.read(_DETECT_BYTES)
    head = raw.lstrip(b"\xef\xbb\xbf \t\r\n")
    return head.startswith(b"[") and any(marker in raw for marker in _DETECT_MARKERS)


def _loads(text: str):
    try:
        return json.loads(text)
    except (ValueError, RecursionError, OverflowError):
        return _INVALID


def _read_bounded(path: Path, warnings: list[str]) -> str:
    """Read a transcript with the shared line/file byte limits."""
    chunks: list[str] = []
    with path.open("rb") as stream:
        for _, text in bounded.numbered_lines(stream, warnings):
            chunks.append(text)
    if any(w.startswith(bounded.LIMIT_WARNING) for w in warnings):
        raise ParseError(warnings[0])
    return "\n".join(chunks)


def _element_lines(text: str) -> list[int]:
    """1-based line number of each top-level object inside a JSON array."""
    lines: list[int] = []
    depth = 0
    string = False
    escape = False
    line = 1
    start: int | None = None
    for ch in text:
        if ch == "\n":
            line += 1
        if string:
            if escape:
                escape = False
            elif ch == "\\":
                escape = True
            elif ch == '"':
                string = False
            continue
        if ch == '"':
            string = True
        elif ch in "[{":
            depth += 1
            if depth == 2 and ch == "{" and start is None:
                start = line
        elif ch in "]}":
            if depth == 2 and ch == "}" and start is not None:
                lines.append(start)
                start = None
            depth -= 1
    if start is not None:
        lines.append(start)
    return lines


def _sibling_metadata(path: Path) -> tuple[str | None, str | None, str | None]:
    """Best-effort cwd and timestamps from a sibling ``ui_messages.json``.

    This file is optional enrichment only; damage or size limits never produce
    parse warnings or abort the primary transcript.
    """
    candidate = path.parent / "ui_messages.json"
    try:
        limit = min(bounded.MAX_LINE_BYTES, 256 * 1024)
        with candidate.open("rb") as stream:
            raw = stream.read(limit + 1)
        if len(raw) > limit:
            return None, None, None
        rows = json.loads(raw.decode("utf-8-sig"))
    except (OSError, ValueError, RecursionError, OverflowError):
        return None, None, None
    if not isinstance(rows, list):
        return None, None, None
    cwd = None
    stamps: list[str] = []
    for row in rows:
        if not isinstance(row, dict):
            continue
        if cwd is None:
            context = row.get("context")
            cwd = _string(context.get("cwd")) if isinstance(context, dict) else _string(row.get("cwd"))
            if cwd is None:
                cwd = _extract_cwd(_string(row.get("text")) or "")
        ts = row.get("ts")
        if isinstance(ts, (int, float)) and not isinstance(ts, bool):
            dt = parse_timestamp(ts / 1000 if abs(ts) >= 1_000_000_000_000 else ts)
            if dt is not None:
                stamps.append(dt.strftime("%Y-%m-%dT%H:%M:%S.%f").rstrip("0").rstrip(".") + "Z")
    return cwd, (min(stamps) if stamps else None), (max(stamps) if stamps else None)


def _extract_cwd(text: str) -> str | None:
    match = _CWD_RE.search(text)
    if match:
        candidate = match.group(1)
        if candidate.startswith(("/", "~", "\\")) or re.match(r"^[A-Za-z]:[\\/]", candidate):
            return candidate
    return None


def _diff_edits(diff: str) -> list[tuple[str, str]]:
    """Split Cline SEARCH/REPLACE and Roo apply_diff blocks into (old, new) pairs."""
    edits: list[tuple[str, str]] = []
    old_lines: list[str] = []
    new_lines: list[str] = []
    state: str | None = None
    for line in diff.splitlines():
        stripped = line.strip()
        if _SEARCH_MARK.match(stripped):
            if state is not None:
                edits.append(("\n".join(old_lines), "\n".join(new_lines)))
            old_lines, new_lines = [], []
            state = "old"
            continue
        if state == "old" and (_ROO_HEADER.match(stripped) or stripped == "-------"):
            continue
        if state == "old" and _SEP_MARK.match(stripped):
            state = "new"
            continue
        if state == "new" and _REPLACE_MARK.match(stripped):
            edits.append(("\n".join(old_lines), "\n".join(new_lines)))
            old_lines, new_lines = [], []
            state = None
            continue
        if state == "old":
            old_lines.append(line)
        elif state == "new":
            new_lines.append(line)
    if state is not None:
        edits.append(("\n".join(old_lines), "\n".join(new_lines)))
    return edits


def _added_text(diff: str) -> str:
    """Added lines of a unified diff, used when no SEARCH/REPLACE block is found."""
    return "\n".join(
        line[1:] for line in diff.splitlines()
        if line.startswith("+") and not line.startswith("+++")
    )


def _edit_actions(args: dict, diff: str | None) -> list[tuple[str, dict]]:
    path = _string(args.get("path")) or _string(args.get("file_path"))
    if not path:
        return []
    edits = _diff_edits(diff) if diff else []
    if not edits:
        fields = {key: value for key, value in args.items() if key != "path"}
        fields["file_path"] = path
        fields.setdefault("old_string", "")
        fields.setdefault("new_string", _added_text(diff or "") or diff or "")
        return [("Edit", fields)]
    actions: list[tuple[str, dict]] = []
    for index, (old, new) in enumerate(edits):
        fields = {"file_path": path, "old_string": old, "new_string": new}
        if index == 0 and diff:
            fields["diff"] = diff
        actions.append(("Edit", fields))
    return actions


def _normalize(name: str, args: dict) -> list[tuple[str, dict]]:
    """Map one Cline/Roo tool call to canonical (name, arguments) pairs."""
    if name == "use_mcp_tool":
        server = _string(args.get("server_name"))
        tool = _string(args.get("tool_name"))
        if not server or not tool:
            return []
        mcp_args = args.get("arguments")
        return [(f"mcp__{server}__{tool}", mcp_args if isinstance(mcp_args, dict) else {})]
    if name == "access_mcp_resource":
        uri = _string(args.get("uri")) or _string(args.get("resource_uri"))
        server = _string(args.get("server_name"))
        if server and uri:
            return [(f"mcp__{server}__access_mcp_resource", {"uri": uri})]
        return [("Read", {"file_path": uri or ""})] if uri else []

    canonical = _NAMES.get(name, name)
    fields = args.copy()
    if canonical == "Bash":
        cmd = _string(fields.get("command"))
        return [("Bash", {"command": cmd})] if cmd else []
    if canonical in ("Read", "Write", "Edit", "Grep", "Glob"):
        path = _string(fields.get("path"))
        if path:
            fields.setdefault("file_path", path)
        if canonical in ("Read", "Write", "Edit") and not _string(fields.get("file_path")):
            return []
    if canonical in ("Grep", "Glob"):
        pattern = _string(fields.get("regex")) or _string(fields.get("pattern"))
        if pattern:
            fields["pattern"] = pattern
        if not pattern and not _string(fields.get("file_path")):
            return []
    if canonical == "WebFetch" and not _string(fields.get("url")):
        match = re.search(r"https?://[^\s<>]+", _string(fields.get("prompt")) or "")
        if match:
            fields["url"] = match.group()
        else:
            return []
    if name in ("replace_in_file", "apply_diff"):
        diff = _string(args.get("diff")) or _string(args.get("content"))
        return _edit_actions(args, diff)
    if name == "insert_content":
        path = _string(args.get("path")) or _string(args.get("file_path"))
        content = _string(args.get("content"))
        if not path or content is None:
            return []
        fields = {key: value for key, value in args.items() if key != "path"}
        fields["file_path"] = path
        fields["old_string"] = ""
        fields["new_string"] = content
        return [("Edit", fields)]
    if name == "search_and_replace":
        path = _string(args.get("path")) or _string(args.get("file_path"))
        search = _string(args.get("search"))
        replace = args.get("replace")
        if not path or search is None or not isinstance(replace, str):
            return []
        fields = {key: value for key, value in args.items() if key != "path"}
        fields["file_path"] = path
        fields["old_string"] = search
        fields["new_string"] = replace
        return [("Edit", fields)]
    if name == "browser_action":
        action = _string(args.get("action")) or ""
        if action.lower() in ("navigate_to_url", "open_url", "fetch") and _string(args.get("url")):
            return [("WebFetch", {"url": args["url"], "action": action})]
    return [(canonical, fields)]


def _result_text(value, warn, depth: int = 0) -> str:
    """Flatten a tool_result ``content`` string or list of blocks."""
    if isinstance(value, str):
        return value
    if value is None:
        return ""
    if depth >= 5:
        warn()
        return ""
    if isinstance(value, list):
        parts: list[str] = []
        for item in value:
            if isinstance(item, str):
                parts.append(item)
            elif isinstance(item, dict):
                if item.get("type") in ("image", "image_url", "resource", "resource_link"):
                    continue
                text = item.get("text")
                if isinstance(text, str):
                    parts.append(text)
                elif isinstance(item.get("content"), (str, list)):
                    parts.append(_result_text(item["content"], warn, depth + 1))
                elif "text" in item or "content" in item or item.get("type") == "text":
                    warn()
            else:
                warn()
        return "\n".join(parts)
    warn()
    return ""


def cline(path: Path) -> Session:
    """Parse one Cline/Roo ``api_conversation_history.json`` into a Session."""
    session = Session("cline", str(path))
    session.session_id = path.parent.name or None
    cwd, started, ended = _sibling_metadata(path)
    session.cwd = cwd
    session.started_at = started
    session.ended_at = ended
    calls = CallIndex()
    groups: dict[str, list[ParsedCall]] = {}
    seen_results: dict[str, str] = {}
    seen_orphans: set[str] = set()
    line = 1

    def warn():
        if len(session.parse_warnings) < _MAX_WARNINGS:
            session.parse_warnings.append(f"line {line}: malformed Cline record")

    text = _read_bounded(path, session.parse_warnings)
    data = _loads(text)
    if data is _INVALID or not isinstance(data, list):
        raise ParseError("invalid Cline conversation history")
    element_lines = _element_lines(text)

    for index, message in enumerate(data):
        line = element_lines[index] if index < len(element_lines) else index + 1
        if not isinstance(message, dict):
            warn()
            continue
        role = _string(message.get("role"))
        content = message.get("content")
        if role not in ("user", "assistant", "system", "tool"):
            warn()
            continue
        session.event_count += 1
        if role == "system":
            if isinstance(content, str):
                session.cwd = session.cwd or _extract_cwd(content)
            continue
        blocks = content if isinstance(content, list) else [content]
        for block_index, block in enumerate(blocks):
            if isinstance(block, str):
                if role == "user" and session.cwd is None:
                    session.cwd = _extract_cwd(block)
                continue
            if not isinstance(block, dict):
                warn()
                continue
            kind = _string(block.get("type"))
            if kind == "tool_use" and role == "assistant":
                cid = _string(block.get("id"))
                name = _string(block.get("name"))
                args = block.get("input")
                if not cid or not name or not isinstance(args, dict):
                    warn()
                    continue
                actions = _normalize(name, args)
                if not actions:
                    warn()
                    continue
                group: list[ParsedCall] = []
                for tool_name, tool_input in actions:
                    call = ParsedCall(
                        "cline", session.path, line, len(session.tool_calls) + 1,
                        tool_name, tool_input, session_id=session.session_id,
                        tool_use_id=cid, cwd=session.cwd,
                    )
                    session.tool_calls.append(call)
                    group.append(call)
                calls.add(session.session_id, cid, group[0])
                if cid in groups:
                    warn()
                    for call in groups[cid] + group:
                        call.invalidate()
                groups[cid] = group
            elif kind == "tool_result" and role == "user":
                cid = _string(block.get("tool_use_id"))
                result = _result_text(block.get("content"), warn)
                if cid is None:
                    key = f"orphan-{line}-{block_index}"
                    if result and key not in seen_orphans and len(seen_orphans) < 1000:
                        seen_orphans.add(key)
                        retain_output(session, session.session_id, line, result)
                    continue
                if cid in seen_results:
                    if result and result != seen_results[cid]:
                        retain_output(session, session.session_id, line, result)
                    continue
                seen_results[cid] = result
                group = groups.get(cid)
                call = calls.get(session.session_id, cid)
                if call is None or calls.blocked(session.session_id, cid):
                    if result:
                        retain_output(session, session.session_id, line, result)
                    continue
                error = block.get("is_error") is True
                for item in group:
                    item.result_text = result
                    item.result_line = line
                    item.record_status("failed" if error else "completed")
            elif kind == "text" and role == "user" and session.cwd is None:
                text_value = block.get("text")
                if isinstance(text_value, str):
                    session.cwd = _extract_cwd(text_value)
    return session
