"""Parser for Claude Code transcript JSONL files.

Format observed in local Claude Code transcripts (schema-only inspection):

* One JSON object per line.
* `type` in {"user", "assistant", ...}; only user/assistant lines carry tool I/O.
* assistant lines: `message.content` is a list of blocks; tool calls are
  `{"type": "tool_use", "id": ..., "name": ..., "input": {...}}`.
* user lines: `message.content` blocks of
  `{"type": "tool_result", "tool_use_id": ..., "content": str|list, "is_error": bool}`.
* top-level fields include `sessionId`, `cwd`, `timestamp`, `uuid`.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

import zstandard

from ..models import Message, Session
from .bounded import lines, numbered_lines
from .base import CallIndex, ParseError, ParsedCall, StringPool, retain_output
from .agents import transcript_stream


def _decode_json(raw: str) -> tuple[Any, str | None]:
    """Decode one JSONL record, treating pathological nesting as invalid.

    json.loads raises RecursionError (not JSONDecodeError) for deeply nested
    input, so an untrusted transcript could otherwise crash the scan.
    """
    try:
        return json.loads(raw), None
    except json.JSONDecodeError as exc:
        return None, exc.msg
    except ValueError:
        # Integer conversion limits raise plain ValueError. Keep decoder details private.
        return None, "invalid value"
    except RecursionError:
        return None, "nesting too deep"


def _stringify_result_content(content: Any) -> str:
    if content is None:
        return ""
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        parts: list[str] = []
        for block in content:
            if isinstance(block, str):
                parts.append(block)
            elif isinstance(block, dict):
                if isinstance(block.get("text"), str):
                    parts.append(block["text"])
                elif block.get("type") == "image":
                    parts.append("[image omitted]")
                elif isinstance(block.get("content"), str):
                    parts.append(block["content"])
        return "\n".join(parts)
    if isinstance(content, dict):
        try:
            return json.dumps(content, ensure_ascii=False)
        except (RecursionError, TypeError, ValueError):
            return "[unserializable result]"
    return str(content)


def _stringify_tool_use_result(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, str):
        return value
    if isinstance(value, dict):
        parts: list[str] = []
        for key in ("stdout", "stderr", "content", "output", "text"):
            item = value.get(key)
            if isinstance(item, str) and item:
                parts.append(item)
            elif isinstance(item, list):
                parts.append(_stringify_result_content(item))
        return "\n".join(parts)
    return ""


def _message_text(content: Any) -> str | None:
    """Collect the text of a user or assistant message.

    A message content is a string, or a list of blocks. Only text blocks hold
    message text; tool calls and tool results do not.
    """
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        parts: list[str] = []
        for block in content:
            if isinstance(block, str):
                parts.append(block)
            elif isinstance(block, dict) and block.get("type") == "text":
                text = block.get("text")
                if isinstance(text, str):
                    parts.append(text)
        if parts:
            return "\n".join(parts)
    return None


def detect_claude_code(path: str | os.PathLike[str]) -> bool:
    """Cheap detection: does this JSONL look like a Claude Code transcript?"""
    p = Path(path)
    name = p.name.lower()
    if not (name.endswith(".jsonl") or name.endswith(".jsonl.zst")):
        return False
    try:
        with p.open("rb") as fh:
            stream = transcript_stream(fh, name)
            checked = 0
            for line in lines(stream, []):
                line = line.strip()
                if not line:
                    continue
                checked += 1
                obj, _ = _decode_json(line)
                if obj is None:
                    if checked >= 10:
                        return False
                    continue
                if not isinstance(obj, dict):
                    continue
                if "type" in obj and (
                    "sessionId" in obj
                    or "message" in obj
                    or obj.get("type") in ("user", "assistant", "summary")
                ):
                    return True
                if checked >= 10:
                    return False
    except (OSError, ParseError, zstandard.ZstdError):
        return False
    return False


class ClaudeCodeParser:
    """Parse a Claude Code JSONL transcript into normalized ToolCall objects."""

    source = "claude-code"

    def parse(self, path: str | os.PathLike[str]) -> Session:
        p = Path(path)
        if not p.exists():
            raise ParseError(f"transcript not found: {p}")
        name = p.name.lower()
        if not (name.endswith(".jsonl") or name.endswith(".jsonl.zst")):
            raise ParseError(f"unsupported transcript extension: {p.suffix}")

        session = Session(source=self.source, path=str(p))
        path_str = session.path
        pool = StringPool()
        pending = CallIndex()
        directories = {}
        order = 0
        first_ts: str | None = None
        last_ts: str | None = None

        try:
            fh = p.open("rb")
        except OSError as exc:
            raise ParseError(f"cannot read transcript {p}: {exc}") from exc

        with fh:
            stream = transcript_stream(fh, name)
            try:
                record_iter = numbered_lines(stream, session.parse_warnings)
            except (ParseError, zstandard.ZstdError) as exc:
                raise ParseError(
                    f"invalid or unreadable compressed transcript: {p}"
                ) from exc
            try:
                for line_no, raw in record_iter:
                    raw = raw.strip()
                    if not raw:
                        continue
                    obj, json_error = _decode_json(raw)
                    if json_error is not None:
                        session.parse_warnings.append(
                            f"line {line_no}: invalid JSON ({json_error})"
                        )
                        continue
                    if not isinstance(obj, dict):
                        session.parse_warnings.append(
                            f"line {line_no}: expected JSON object"
                        )
                        continue

                    session.event_count += 1
                    ts = obj.get("timestamp") if isinstance(obj.get("timestamp"), str) else None
                    if ts:
                        if first_ts is None:
                            first_ts = ts
                        last_ts = ts
                    raw_sid = obj.get("sessionId")
                    sid = pool(raw_sid if isinstance(raw_sid, str) else None)
                    if session.session_id is None and sid is not None:
                        session.session_id = sid
                    raw_cwd = obj.get("cwd")
                    cwd = pool(raw_cwd if isinstance(raw_cwd, str) else None)
                    if cwd is not None:
                        directories[sid] = cwd
                    if session.cwd is None and cwd is not None:
                        session.cwd = cwd

                    obj_type = obj.get("type")
                    message = obj.get("message")
                    if not isinstance(message, dict):
                        continue
                    content = message.get("content")

                    if obj_type in ("user", "assistant"):
                        text = _message_text(content)
                        if text:
                            session.messages.append(
                                Message(
                                    source=self.source,
                                    path=path_str,
                                    line=line_no,
                                    role=obj_type,
                                    text=text,
                                    timestamp=ts,
                                )
                            )

                    if obj_type == "assistant" and isinstance(content, list):
                        for block in content:
                            if not isinstance(block, dict):
                                continue
                            if block.get("type") != "tool_use":
                                continue
                            name = block.get("name")
                            if not isinstance(name, str) or not name.strip():
                                session.parse_warnings.append(
                                    f"line {line_no}: tool_use missing a valid name"
                                )
                                continue
                            name = pool(name)
                            tool_input = block.get("input")
                            if not isinstance(tool_input, dict):
                                tool_input = {"_raw": tool_input}
                            call = ParsedCall(
                                source=self.source,
                                path=path_str,
                                line=line_no,
                                order=order,
                                tool_name=name,
                                tool_input=tool_input,
                                session_id=sid,
                                timestamp=ts,
                                uuid=obj.get("uuid")
                                if isinstance(obj.get("uuid"), str)
                                else None,
                                cwd=directories.get(sid),
                                tool_use_id=block.get("id")
                                if isinstance(block.get("id"), str)
                                else None,
                            )
                            order += 1
                            session.tool_calls.append(call)
                            pending.add(sid, call.tool_use_id, call)

                    elif obj_type == "user" and isinstance(content, list):
                        for block in content:
                            if not isinstance(block, dict):
                                continue
                            if block.get("type") != "tool_result":
                                continue
                            tool_use_id = block.get("tool_use_id")
                            if not isinstance(tool_use_id, str):
                                continue
                            call = pending.get(sid, tool_use_id)
                            text = _stringify_result_content(block.get("content"))
                            if not text:
                                text = _stringify_tool_use_result(obj.get("toolUseResult"))
                            if call is None:
                                if pending.blocked(sid, tool_use_id):
                                    retain_output(session, sid, line_no, text)
                                continue
                            if call.result_text and text != call.result_text:
                                retain_output(session, sid, line_no, text)
                            if not call.result_text:
                                call.result_text = text
                                call.result_line = line_no
                                call.result_timestamp = ts
                                call.result_uuid = obj.get("uuid") if isinstance(obj.get("uuid"), str) else None
                            status = block.get("status")
                            call.record_status(status)
                            if block.get("is_error") is True and status not in (
                                "denied", "declined", "rejected"
                            ):
                                call.record_status("failed")
                            elif block.get("is_error") is False and status not in (
                                "pending", "running", "in_progress"
                            ):
                                call.record_status("completed")
            except (ParseError, zstandard.ZstdError):
                if not session.event_count:
                    raise ParseError(
                        f"invalid or unreadable compressed transcript: {p}"
                    )
                session.parse_warnings.insert(
                    0, "Incomplete audit: damaged compressed zstd frame"
                )

        session.started_at = first_ts
        session.ended_at = last_ts
        return session
