"""Gemini CLI recordings, google-gemini/gemini-cli v0.25.0 and v0.74.1.

See packages/core/src/services/chatRecordingService.ts and chatRecordingTypes.ts.
Audit recorded actions even when the conversation is later rewound or compacted.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

from ..models import Session
from . import bounded
from .base import ParseError, ParsedCall, retain_output

_NAMES = {
    "run_shell_command": "Bash", "write_file": "Write", "replace": "Edit",
    "edit": "Edit", "read_file": "Read", "web_fetch": "WebFetch",
    "google_web_search": "WebSearch", "search_file_content": "Grep",
    "grep_search": "Grep", "glob": "Glob", "list_directory": "LS",
}
_STATUSES = {
    "success": "completed", "error": "failed", "cancelled": "failed",
    "executing": "pending", "scheduled": "pending", "validating": "pending",
    "awaiting_approval": "pending", "awaiting_confirmation": "pending",
}


def _string(value):
    return value if isinstance(value, str) and value.strip() else None


def _decode(raw):
    try:
        obj = json.loads(raw)
        if isinstance(obj, dict):
            json.dumps(obj, ensure_ascii=False, allow_nan=False).encode()
            return obj
    except (ValueError, RecursionError, OverflowError):
        pass
    return {}


def detect_gemini(path: Path) -> bool:
    if path.suffix == ".json":
        return True
    if path.suffix != ".jsonl":
        return False
    with path.open("rb") as stream:
        for n, raw in bounded.numbered_lines(stream, []):
            row = _decode(raw)
            if "sessionId" in row and "type" not in row and ("projectHash" in row or "startTime" in row):
                return True
            if row.get("type") == "gemini" and "toolCalls" in row:
                return True
            if n >= 10 or row:
                break
    return False


def maybe_gemini_document(path: Path) -> bool:
    """False only for a .json file that is clearly not a Gemini recording.

    A damaged or oversized document cannot be checked as a whole. It counts as a
    recording if it holds a key of the writer, or ends before the first one.
    """
    limit = min(bounded.MAX_LINE_BYTES, bounded.MAX_FILE_BYTES)
    with path.open("rb") as stream:
        raw = stream.read(limit + 1)
    if len(raw) <= limit:
        try:
            obj = json.loads(raw)
            return isinstance(obj, dict) and len(
                {"sessionId", "projectHash", "messages"}.intersection(obj)) >= 2
        except (ValueError, RecursionError):
            pass
    start = raw[:4096].translate(None, b"\0 \t\r\n")
    return b'{"sessionId"'.startswith(start[:12]) or any(
        key in raw for key in (b'"sessionId"', b'"projectHash"', b'"toolCalls"'))


def _records(path, warnings):
    with path.open("rb") as stream:
        if path.suffix == ".json":
            limit = min(bounded.MAX_LINE_BYTES, bounded.MAX_FILE_BYTES)
            raw = stream.read(limit + 1)
            if len(raw) > limit:
                raise ParseError(f"{bounded.LIMIT_WARNING} exceeded (JSON record bytes)")
            yield 1, _decode(raw.decode("utf-8-sig"))
        else:
            for n, raw in bounded.numbered_lines(stream, warnings):
                if raw.strip():
                    yield n, _decode(raw)


def normalize_tool(name, args):
    """Map a Gemini tool call to the names and arguments the rules use.

    The hook reads the same names from a BeforeTool payload as this parser
    reads from a recording, so both places judge a call the same way.
    """
    name = _NAMES.get(name, name)
    args = args.copy()
    if name in ("Read", "Write", "Edit") and "path" in args:
        args.setdefault("file_path", args["path"])
    if name == "WebFetch" and "url" not in args:
        match = re.search(r"https?://[^\s<>]+", _string(args.get("prompt")) or "")
        if match:
            args["url"] = match.group()
    return name, args


def _output(value):
    parts = value if isinstance(value, list) else [value]
    texts = []
    for part in parts:
        if isinstance(part, dict):
            response = part.get("functionResponse")
            if isinstance(response, dict):
                part = response.get("response", response)
                if isinstance(part, dict):
                    part = part.get("output", part)
            elif isinstance(part.get("text"), str):
                part = part["text"]
        elif not isinstance(part, str):
            raise ValueError
        texts.append(part if isinstance(part, str) else json.dumps(part, ensure_ascii=False))
    return "\n".join(texts)


def gemini(path: Path) -> Session:
    session = Session("gemini", str(path))
    calls = {}

    def warn():
        if len(session.parse_warnings) < 50:
            session.parse_warnings.append(f"line {line}: malformed Gemini record")

    def consume(message, patch=False):
        if not isinstance(message, dict):
            warn()
            return
        mid = _string(message.get("id"))
        if not mid:
            warn()
        if not patch:
            if not _string(message.get("timestamp")):
                warn()
            session.event_count += 1
            if message.get("type") in ("user", "info", "warning", "error"):
                if "toolCalls" in message:
                    warn()
                return
            if message.get("type") != "gemini":
                warn()
                return
        tools = message.get("toolCalls", [])
        if not isinstance(tools, list):
            warn()
            return
        for item in tools:
            if not isinstance(item, dict):
                warn()
                continue
            cid = _string(item.get("id"))
            key = mid, cid
            call = calls.get(key)
            if not cid:
                warn()
            if patch:
                if call is None:
                    warn()
                    continue
            else:
                name, args = _string(item.get("name")), item.get("args")
                if not name or not isinstance(args, dict):
                    warn()
                    continue
                name, args = normalize_tool(name, args)
                if name == "Bash" and not _string(args.get("command")):
                    warn()
                if name in ("Read", "Write", "Edit") and not _string(args.get("file_path")):
                    warn()
                if call and (call.tool_name != name or call.tool_input != args):
                    warn()
                    call = None
                if not call:
                    call = ParsedCall(
                        "gemini", session.path, line, len(session.tool_calls) + 1,
                        name, args, session_id=session.session_id, tool_use_id=cid,
                        timestamp=_string(item.get("timestamp")) or _string(message.get("timestamp")),
                        cwd=_string(args.get("cwd")) or session.cwd, uuid=mid,
                    )
                    session.tool_calls.append(call)
                    if mid and cid:
                        calls[key] = call
                status = _string(item.get("status"))
                if status not in _STATUSES:
                    warn()
                call.record_status(_STATUSES.get(status))
            result = item.get("result")
            if result is None:
                result = item.get("resultDisplay")
            if result is not None:
                try:
                    text = _output(result)
                    if call.result_text and call.result_text != text:
                        retain_output(session, session.session_id, call.result_line, call.result_text)
                    call.result_text = text
                    call.result_line = line
                except (ValueError, RecursionError):
                    warn()

    for line, row in _records(path, session.parse_warnings):
        if path.suffix == ".json" and not ("sessionId" in row and "messages" in row):
            raise ParseError("invalid Gemini JSON recording")
        if "$patch" in row:
            patch = row["$patch"]
            if not patch or not isinstance(patch, dict) or not isinstance(patch.get("updates", []), list):
                warn()
                continue
            if "id" in patch:
                consume(patch, True)
            for update in patch.get("updates", []):
                consume(update, True)
        elif "$rewindTo" in row:
            if not _string(row["$rewindTo"]):
                warn()
        elif "sessionId" in row or "$set" in row or "messages" in row:
            meta = row.get("$set", row)
            if not meta or not isinstance(meta, dict):
                warn()
                continue
            sid = _string(meta.get("sessionId"))
            if sid and session.session_id and sid != session.session_id:
                warn()
                continue
            session.session_id = sid or session.session_id
            session.cwd = _string(meta.get("cwd")) or session.cwd
            session.started_at = _string(meta.get("startTime")) or session.started_at
            session.ended_at = _string(meta.get("lastUpdated")) or session.ended_at
            messages = meta.get("messages", [])
            if not isinstance(messages, list):
                warn()
                continue
            for message in messages:
                consume(message)
        else:
            consume(row)
    if not session.session_id or not session.event_count:
        if not session.parse_warnings and not session.session_id:
            raise ParseError("invalid Gemini recording")
        session.parse_warnings.append("incomplete Gemini recording")
    return session
