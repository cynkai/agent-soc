"""Read Codex rollout events and OpenCode tool parts without executing inputs."""
from __future__ import annotations

import json
import re
import shlex
import sqlite3
import subprocess
from contextlib import closing
from pathlib import Path

from ..models import Session, ToolCall
from .base import ParseError
from .claude_code import _stringify_result_content


def _text(value):
    return value if isinstance(value, str) else None


def _tool(session, line, name, args, call_id, cwd, timestamp=None):
    if not isinstance(args, dict):
        session.parse_warnings.append(f"record {line}: invalid arguments")
        args = {}
    if name in ("shell", "shell_command", "exec_command", "bash"):
        cmd = args.get("cmd", args.get("command"))
        if isinstance(cmd, list):
            if len(cmd) >= 3 and cmd[-2] in ("-c", "-lc"):
                cmd = cmd[-1]
            else:
                cmd = shlex.join(cmd) if all(isinstance(x, str) for x in cmd) else None
        name, args = "Bash", {"command": _text(cmd) or ""}
    elif name == "edit":
        args = {**args, "new_string": args.get("newString", args.get("new_string"))}
    call = ToolCall(session.source, session.path, line, len(session.tool_calls) + 1,
                    name, args, session_id=session.session_id, timestamp=timestamp,
                    cwd=cwd, tool_use_id=_text(call_id))
    session.tool_calls.append(call)
    return call


def _patch(session, line, patch, call_id, cwd, timestamp):
    blocks = re.split(r"^\*\*\* (?:Add|Update|Delete) File: (.+)$", patch, flags=re.M)
    first = None
    for target, body in zip(blocks[1::2], blocks[2::2]):
        move = re.search(r"^\*\*\* Move to: (.+)$", body, re.M)
        content = "\n".join(row[1:] for row in body.splitlines() if row.startswith("+"))
        for path in [target] + ([move[1]] if move else []):
            call = _tool(session, line, "Write", {"file_path": path.strip(), "content": content},
                         call_id, cwd, timestamp)
            first = first or call
    if not first:
        session.parse_warnings.append(f"record {line}: unrecognized patch")
        first = _tool(session, line, "apply_patch", {}, call_id, cwd, timestamp)
    return first


def _workdir(args, cwd):
    value = _text(args.get("workdir")) if isinstance(args, dict) else None
    if not value:
        return cwd
    return str(Path(cwd) / value) if cwd else value


def _wrapper(session, line, source, key, cwd, ts):
    # Only decode literal JSON arguments. Never run JavaScript or evaluate expressions.
    session.parse_warnings.append(f"line {line}: JavaScript wrapper, partial coverage")
    first = None
    for match in re.finditer(r"\btools\.(exec_command|apply_patch)\(\s*", source):
        try:
            value, end = json.JSONDecoder().raw_decode(source, match.end())
        except (ValueError, RecursionError):
            continue
        if not source.startswith(")", end):
            continue
        if match[1] == "exec_command" and isinstance(value, dict):
            call = _tool(session, line, match[1], value, key, _workdir(value, cwd), ts)
        elif match[1] == "apply_patch" and isinstance(value, str):
            call = _patch(session, line, value, key, cwd, ts)
        else:
            continue
        first = first or call
    return first or _tool(session, line, "exec", {}, key, cwd, ts)


def _rollout(path, stream):
    session = Session("codex", str(path))
    pending = {}
    recognized = False
    cwd = None
    for line, raw in enumerate(stream, 1):
        if not raw.strip():
            continue
        try:
            obj = json.loads(raw)
        except (ValueError, RecursionError):
            session.parse_warnings.append(f"line {line}: invalid JSON")
            continue
        if not isinstance(obj, dict) or not isinstance(obj.get("payload"), dict):
            continue
        kind, data = obj.get("type"), obj["payload"]
        ts = _text(obj.get("timestamp"))
        session.event_count += 1
        session.started_at = session.started_at or ts
        session.ended_at = ts or session.ended_at
        if kind in ("session_meta", "turn_context"):
            if kind == "session_meta":
                recognized = True
                session.session_id = _text(data.get("id"))
            cwd = _text(data.get("cwd")) or cwd
            session.cwd = session.cwd or cwd
            continue
        if kind != "response_item":
            continue
        tag = data.get("type")
        key = _text(data.get("call_id"))
        if tag in ("function_call_output", "custom_tool_call_output"):
            recognized = True
            call = pending.pop(key, None)
            if call is None:
                session.parse_warnings.append(f"line {line}: unmatched output")
                call = _tool(session, line, "output", {}, key, cwd, ts)
            call.result_text = _stringify_result_content(data.get("output"))
            call.result_line, call.result_timestamp = line, ts
        elif tag in ("function_call", "custom_tool_call"):
            recognized = True
            name = _text(data.get("name")) or "unknown"
            args = data.get("arguments", {})
            if isinstance(args, str):
                try:
                    args = json.loads(args)
                except (ValueError, RecursionError):
                    args = None
            if name == "exec" and tag == "custom_tool_call":
                call = _wrapper(session, line, _text(data.get("input")) or "", key, cwd, ts)
            elif name == "apply_patch":
                patch = data.get("input") or (args.get("patch") if isinstance(args, dict) else "")
                call = _patch(session, line, _text(patch) or "", key, cwd, ts)
            else:
                call = _tool(session, line, name, args, key, _workdir(args, cwd), ts)
            if key:
                pending[key] = call
    if not recognized:
        raise ParseError("not recognized as a supported transcript")
    return session


def codex(path: Path) -> Session:
    with path.open("rb", buffering=0) as stream:
        if path.suffix.lower() != ".zst":
            return _rollout(path, stream)
        if stream.read(4) != b"\x28\xb5\x2f\xfd":
            raise ParseError("not supported: invalid Zstandard header")
        stream.seek(0)
        try:
            with subprocess.Popen(["zstd", "-dcq"], stdin=stream, stdout=subprocess.PIPE,
                                  stderr=subprocess.DEVNULL) as proc:
                session = _rollout(path, proc.stdout)
                if proc.wait():
                    raise ParseError("incomplete Zstandard stream")
                return session
        except FileNotFoundError:
            raise ParseError("install zstd to read compressed rollouts") from None


def _part(session, part, line):
    if not isinstance(part, dict) or part.get("type") != "tool":
        return
    session.event_count += 1
    state = part.get("state")
    if not isinstance(state, dict):
        session.parse_warnings.append(f"record {line}: invalid tool state")
        return
    args = state.get("input")
    cwd = _workdir(args, session.cwd)
    name = _text(part.get("tool")) or "unknown"
    if name == "apply_patch" and isinstance(args, dict):
        call = _patch(session, line, _text(args.get("patchText")) or "", part.get("callID"), cwd, None)
    else:
        call = _tool(session, line, name, args, part.get("callID"), cwd)
    call.result_is_error = state.get("status") == "error"
    result = state.get("error" if call.result_is_error else "output")
    if result is not None:
        call.result_text = _stringify_result_content(result)
        call.result_line = line


def _detect_legacy_tables(db) -> bool:
    """Check if the DB has legacy schema tables (session, part)."""
    try:
        tables = {r[0] for r in db.execute(
            "SELECT name FROM sqlite_master WHERE type='table'"
        ).fetchall()}
        return {"session", "part"} & tables != set()
    except Exception:
        return False


def _detect_v2_tables(db) -> bool:
    """Check if the DB has v2 schema tables."""
    try:
        tables = {r[0] for r in db.execute(
            "SELECT name FROM sqlite_master WHERE type='table'"
        ).fetchall()}
        return {"session_v2", "session_message", "session_part"} & tables != set()
    except Exception:
        return False


def _opencode_v2_parts(db, sessions: dict[str, Session], path: Path) -> None:
    """Parse v2 schema tables: session_v2, session_message, session_part."""
    # Parse session_v2 -> map to existing Session model
    try:
        for row in db.execute("SELECT id, directory FROM session_v2"):
            sid = _text(row[0])
            directory = _text(row[1])
            if sid and sid not in sessions:
                sessions[sid] = Session("opencode", str(path), sid, directory)
    except Exception:
        pass

    # Parse session_part -> map to ToolCall model, maintaining rowid-based line numbers
    try:
        # session_part may have columns: rowid, session_id, time_created, data, type, ...
        part_rows = db.execute("""
            SELECT p.rowid, p.session_id, p.data, p.type
            FROM session_part p
            WHERE p.type = 'tool' OR p.data LIKE '%tool%'
            ORDER BY p.session_id, p.time_created, p.rowid
        """).fetchall()
        for row in part_rows:
            rowid, sid, raw, ptype = row
            if not sid or sid not in sessions:
                continue
            try:
                part = json.loads(raw)
            except (TypeError, ValueError, RecursionError):
                sessions[sid].parse_warnings.append(f"row {rowid}: invalid JSON")
                continue
            if not isinstance(part, dict) or part.get("type") != "tool":
                continue
            _part(sessions[sid], part, rowid)
    except Exception:
        pass


def _opencode_legacy_parts(db, path: Path, sessions: dict[str, Session]) -> None:
    """Parse legacy schema tables: session, part (backward compatible)."""
    for row, sid, directory, raw in db.execute("""
        SELECT p.rowid, p.session_id, s.directory, p.data
        FROM part p JOIN session s ON s.id = p.session_id
        ORDER BY p.session_id, p.time_created, p.rowid
    """):
        if sid not in sessions:
            sessions[sid] = Session("opencode", str(path), _text(sid), _text(directory))
        try:
            part = json.loads(raw)
        except (TypeError, ValueError, RecursionError):
            sessions[sid].parse_warnings.append(f"row {row}: invalid JSON")
            continue
        _part(sessions[sid], part, row)


def opencode(path: Path) -> list[Session]:
    if path.suffix.lower() == ".json":
        data = json.loads(path.read_bytes())
        if not isinstance(data, dict) or not isinstance(data.get("info"), dict) or not isinstance(data.get("messages"), list):
            raise ParseError("expected OpenCode session export")
        info = data["info"]
        session = Session("opencode", str(path), _text(info.get("id")), _text(info.get("directory")))
        index = 0
        for message in data["messages"]:
            if not isinstance(message, dict) or not isinstance(message.get("parts"), list):
                session.parse_warnings.append("invalid message parts")
                continue
            for part in message["parts"]:
                index += 1
                _part(session, part, index)
        return [session]

    sessions: dict[str, Session] = {}
    with closing(sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True)) as db:
        db.execute("PRAGMA trusted_schema=OFF")
        db.execute("PRAGMA query_only=ON")

        # Step 1: Parse legacy session/part tables (backward compatible)
        has_legacy = _detect_legacy_tables(db)
        if has_legacy:
            _opencode_legacy_parts(db, path, sessions)

        # Step 2: Parse v2 schema tables (session_v2, session_message, session_part)
        has_v2 = _detect_v2_tables(db)
        if has_v2:
            _opencode_v2_parts(db, sessions, path)

    if not sessions:
        raise ParseError("no OpenCode session parts")
    return list(sessions.values())
