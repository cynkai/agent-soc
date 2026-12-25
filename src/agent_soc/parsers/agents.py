"""Read Codex rollouts and static OpenCode snapshots without executing tools."""

import json
import re
import sqlite3
from contextlib import closing
from pathlib import Path
from urllib.parse import unquote, urlsplit

import zstandard

from ..models import Session
from . import bounded
from .bounded import LIMIT_WARNING, numbered_lines
from .base import (
    CallIndex,
    ParseError,
    ParsedCall,
    StringPool,
    parse_timestamp,
    retain_output,
    timestamp_sort_key,
)


def _object(value, *, warnings=None, line=None):
    if isinstance(value, (str, bytes, bytearray, memoryview)):
        raw = value
        if isinstance(raw, memoryview):
            raw = raw.tobytes()
        if isinstance(raw, (bytes, bytearray)):
            if raw.startswith(b"\xef\xbb\xbf"):
                raw = raw[3:]
        elif isinstance(raw, str) and raw.startswith("\ufeff"):
            raw = raw[1:]
        try:
            value = json.loads(raw)
        except (ValueError, RecursionError):
            # Invalid JSON and pathologically nested JSON are both just
            # unreadable records; neither may abort the scan.
            if warnings is not None:
                warnings.append(f"invalid tool arguments at record {line}")
            return {}
    return value if isinstance(value, dict) else {}


def _text(value):
    return value if isinstance(value, str) else None


def _tool_name(value):
    return value if isinstance(value, str) and value.strip() else None


def _id(value):
    if isinstance(value, str):
        return value or None
    if isinstance(value, int) and not isinstance(value, bool):
        return str(value)
    return None


def _payload_len(data: object) -> int:
    if isinstance(data, memoryview):
        return data.nbytes
    if isinstance(data, (bytes, bytearray)):
        return len(data)
    if isinstance(data, str):
        # UTF-8 byte length is always >= len(data) (code points), so a char
        # count over the limit is already over the byte limit without copying.
        if data.isascii() or len(data) > bounded.MAX_LINE_BYTES:
            return len(data)
        return len(data.encode("utf-8"))
    return 0


def _add(session, line, name, args, call_id, timestamp=None, pool=None):
    args = _object(args)
    if name in ("exec_command", "shell_command", "shell", "bash"):
        cmd = args.get("cmd", args.get("command"))
        if isinstance(cmd, list):
            cmd = cmd[-1] if len(cmd) >= 3 and cmd[-2] in ("-c", "-lc") else " ".join(map(str, cmd))
        args = dict(args, command=_text(cmd) or "")
        name = "Bash"
    elif name in ("edit", "write", "read"):
        updates = {}
        if "path" in args and "file_path" not in args:
            updates["file_path"] = args["path"]
        if name == "edit" and "newString" in args and "new_string" not in args:
            updates["new_string"] = args["newString"]
        if updates:
            args = dict(args, **updates)
    if pool is not None:
        name = pool(name)
    call = ParsedCall(
        session.source, session.path, line, len(session.tool_calls) + 1, name, args,
        session_id=session.session_id, timestamp=_text(timestamp),
        cwd=_text(args.get("workdir")) or _text(args.get("cwd")) or session.cwd,
        tool_use_id=_text(call_id),
    )
    session.tool_calls.append(call)
    return call


class _FrameReader:
    """Check frame completion explicitly, including concatenated rollouts."""

    def __init__(self, raw):
        self.raw = raw
        self.decoder = None
        self.compressed = b""
        self.output = memoryview(b"")

    def read(self, size):
        while not self.output:
            # Small feeds bound expansion even for consecutive run-length blocks.
            data = self.compressed or self.raw.read(128)
            if not data:
                if self.decoder is not None:
                    raise ParseError("invalid or unreadable transcript: truncated zstd frame")
                return b""
            if self.decoder is None:
                self.decoder = zstandard.ZstdDecompressor().decompressobj()
            self.output = memoryview(self.decoder.decompress(data))
            self.compressed = self.decoder.unused_data
            if self.decoder.eof:
                self.decoder = None
        chunk = self.output[:size].tobytes()
        self.output = self.output[size:]
        return chunk


def transcript_stream(raw, name):
    # A .jsonl alias can win deduplication over the original .jsonl.zst.
    if name.lower().endswith(".zst") or raw.peek(4).startswith(zstandard.FRAME_HEADER):
        return _FrameReader(raw)
    return raw


def _codex_lines(path, session):
    with path.open("rb") as raw:
        stream = transcript_stream(raw, path.name)
        try:
            yield from numbered_lines(stream, session.parse_warnings)
        except (ParseError, zstandard.ZstdError):
            if not session.event_count:
                raise
            session.parse_warnings.insert(0, "Incomplete audit: damaged zstd frame")


def _output_text(value):
    """Newer clients store an output as a list of blocks instead of a string."""
    if isinstance(value, list):
        return "\n".join(filter(None, (_text(_object(block).get("text")) for block in value)))
    return _text(value) or ""


def _directory(value):
    """Newer clients record the directory of a command as a file URL."""
    path = _text(value)
    if path and path.startswith("file://"):
        path = unquote(urlsplit(path).path)
        if re.match(r"/[A-Za-z]:", path):  # file:///C:/repo
            path = path[1:]
    return path


# Each section of a patch begins with the file that it writes.
_PATCH_FILE_RE = re.compile(r"^\*\*\* (?:Add File|Update File|Move to): (.*)$", re.M)


def _added_text(diff):
    return "\n".join(line[1:] for line in diff.split("\n") if line.startswith("+"))


def _patch_writes(args):
    """The files that a patch writes, each with the text that it adds."""
    fields = _object(args)
    # Codex passes the patch itself or as "input", and OpenCode as "patchText".
    patch = fields.get("input") or fields.get("patchText") or fields.get("patch") or args
    parts = _PATCH_FILE_RE.split(_text(patch) or "")
    return [
        {"file_path": path.strip(), "content": _added_text(section)}
        for path, section in zip(parts[1::2], parts[2::2])
    ]


def _item_calls(item):
    """The tool calls that a finished item records, and the output they share."""
    kind = item.get("type")
    if item.get("source") == "user_shell":  # typed by the user, not the agent
        return [], None
    if kind == "CommandExecution":
        args = {"cmd": item.get("command"), "workdir": _directory(item.get("cwd"))}
        return [("exec_command", args)], item.get("aggregated_output")
    if kind == "FileChange":
        writes = []
        for path, change in _object(item.get("changes")).items():
            change = _object(change)
            if change.get("type") == "delete":
                continue
            target = _text(change.get("move_path"))
            if target:
                writes.append({"file_path": path})
            text = _text(change.get("content")) or _added_text(_text(change.get("unified_diff")) or "")
            writes.append({"file_path": target or path, "content": text})
        return [("Write", write) for write in writes if write["file_path"]], None
    if kind == "McpToolCall":
        output = _object(item.get("result")).get("content") or _object(item.get("error")).get("message")
        return [(f"mcp__{item.get('server')}__{item.get('tool')}", item.get("arguments"))], output
    return [], None


def _end_inherited_history(session, fork):
    """Return to the subagent's identity and mark the calls it only inherited."""
    _, session.session_id, session.cwd, first = fork
    for call in session.tool_calls[first:]:
        call.inherited = call.session_id != session.session_id


def codex(path: Path) -> Session:
    session = Session("codex", str(path))
    pool = StringPool()
    directories = {}
    named_calls = CallIndex()
    calls = CallIndex()
    patches = {}
    recognized = False
    fork = None
    script = None  # the exec or wait call whose output is still to come
    for line, value in _codex_lines(path, session):
        row = _object(value)
        if not row:
            session.parse_warnings.append(f"invalid record at line {line}")
            continue
        session.event_count += 1
        # As in Claude Code, preserve source strings in transcript order.
        timestamp = _text(row.get("timestamp"))
        if timestamp:
            if session.started_at is None:
                session.started_at = timestamp
            session.ended_at = timestamp
        item = _object(row.get("payload"))
        ordinal = row.get("ordinal")
        if fork and type(ordinal) is int and ordinal >= fork[0]:
            _end_inherited_history(session, fork)
            calls = named_calls
            fork = script = None
        if row.get("type") == "session_meta":
            recognized = True
            script = None
            session.session_id = pool(_text(item.get("id")))
            # Named sessions can resume after intervening rollouts. Anonymous
            # segments have no identity that can safely link them across headers.
            sid = session.session_id
            session.cwd = pool(_text(item.get("cwd")))
            if sid and sid.strip():
                calls = named_calls
                if "cwd" not in item:
                    session.cwd = directories.get(sid)
                else:
                    directories[sid] = session.cwd
                # A forked subagent's file opens with its own metadata, then
                # repeats its parent's metadata and history up to this ordinal.
                start = item.get("subagent_history_start_ordinal")
                if fork is None and type(start) is int:
                    fork = start, sid, session.cwd, len(session.tool_calls)
            else:
                calls = CallIndex()
        if row.get("type") == "event_msg" and item.get("type") == "exec_command_end":
            call = calls.get(session.session_id, _text(item.get("call_id")))
            if call and call.tool_name == "Bash":
                call.record_status(item.get("status"), item.get("exit_code"))
            continue
        if row.get("type") == "event_msg" and item.get("type") == "item_completed":
            item = _object(item.get("item"))
            key = _text(item.get("id"))
            status = item.get("status"), item.get("exit_code")
            call = calls.get(session.session_id, key)
            if call or calls.blocked(session.session_id, key):
                # The model made this call itself, so it is in the list already.
                for call in [call] if call else patches.get((session.session_id, key), ()):
                    call.record_status(*status)
                continue
            found, output = _item_calls(item)
            for name, args in found:
                call = _add(session, line, name, args, key, timestamp, pool)
                call.record_status(*status)
                call.result_text = _output_text(output)
                call.result_line = line
                call.result_timestamp = timestamp
                if script:
                    # A script is listed as what it ran. What it printed only
                    # repeats the outputs that are recorded with its commands.
                    call.order = script.order
                    session.tool_calls[script.order - 1] = session.tool_calls.pop()
                    script = None
            continue
        if row.get("type") != "response_item":
            continue
        kind = item.get("type")
        key = _text(item.get("call_id"))
        if kind in ("function_call", "custom_tool_call"):
            recognized = True
            if not _tool_name(item.get("name")):
                session.parse_warnings.append(f"invalid tool name at line {line}")
                continue
            args = item.get("arguments", item.get("input"))
            if item["name"] == "apply_patch":
                calls.add(session.session_id, key, None)
                patches.setdefault((session.session_id, key), []).extend(
                    _add(session, line, "Write", write, key, timestamp)
                    for write in _patch_writes(args)
                )
                continue
            if kind == "function_call" and "arguments" in item:
                args = _object(args, warnings=session.parse_warnings, line=line)
            call = _add(session, line, item["name"], args, key, timestamp, pool)
            calls.add(session.session_id, key, call)
            if item["name"] in ("exec", "wait"):
                script = call
        elif kind in ("function_call_output", "custom_tool_call_output"):
            if script and script.tool_use_id == key:
                script = None
            call = calls.get(session.session_id, key)
            output = _output_text(item.get("output"))
            if calls.blocked(session.session_id, key) or (
                call and call.result_text and call.result_text != output
            ):
                retain_output(session, session.session_id, line, output)
            if call:
                if not call.result_text:
                    call.result_text = output
                    call.result_line = line
                    call.result_timestamp = timestamp
                call.record_status(item.get("status"))
    if not recognized:
        if session.parse_warnings and session.parse_warnings[0].startswith(LIMIT_WARNING):
            raise ParseError(session.parse_warnings[0])
        raise ParseError("not recognized as Claude Code or Codex JSONL")
    if fork:
        _end_inherited_history(session, fork)
    return session


def _opencode_result_text(state: dict) -> str:
    """Extract tool result or error text from legacy or v2 OpenCode state."""
    output = _text(state.get("output"))
    if output:
        return output
    content = state.get("content")
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        parts = []
        for block in content:
            if isinstance(block, str):
                parts.append(block)
            elif isinstance(block, dict):
                if isinstance(block.get("text"), str):
                    parts.append(block["text"])
                elif isinstance(block.get("content"), str):
                    parts.append(block["content"])
        if parts:
            return "\n".join(parts)
    err = state.get("error")
    if isinstance(err, str):
        return err
    if isinstance(err, dict):
        return _text(err.get("message")) or ""
    return ""


def _opencode_table_columns(db, table: str) -> set[str]:
    return {r[1].lower() for r in db.execute(f"PRAGMA table_info({table})")}


def _load_opencode_sessions(db, table: str, columns: set[str], path: Path,
                            sessions: dict, duplicate_ids: set, pool: StringPool,
                            warnings: list[str]) -> int:
    """Load sessions from `session` or `session_v2`, isolating duplicates."""
    directory = "directory" if "directory" in columns else "NULL"
    try:
        rows = list(db.execute(f"SELECT id, {directory} FROM {table}"))
    except sqlite3.Error as exc:
        raise ParseError(f"OpenCode database missing session table: {exc}") from exc
    if directory == "NULL":
        warnings.append(f"missing {table}.directory; workspace unknown")
    seen_in_table = set()
    invalid = 0
    for raw_sid, cwd in rows:
        sid = _id(raw_sid)
        if sid is None:
            invalid += 1
            continue
        if sid in seen_in_table or sid in duplicate_ids:
            duplicate_ids.add(sid)
            sessions.pop(sid, None)
            continue
        seen_in_table.add(sid)
        cwd_text = pool(_text(cwd))
        existing = sessions.get(sid)
        if existing is not None:
            if existing.cwd and cwd_text and existing.cwd != cwd_text:
                duplicate_ids.add(sid)
                sessions.pop(sid, None)
                continue
            if existing.cwd is None and cwd_text is not None:
                existing.cwd = cwd_text
        else:
            sessions[sid] = Session("opencode", str(path), sid, cwd_text)
    return invalid


def _update_session_times(session: Session, time_created) -> None:
    if time_created is None:
        return
    dt = parse_timestamp(time_created)
    if dt is None:
        return
    iso = dt.strftime("%Y-%m-%dT%H:%M:%S.%f").rstrip("0").rstrip(".") + "Z"
    if session.started_at is None or timestamp_sort_key(iso) < timestamp_sort_key(session.started_at):
        session.started_at = iso
    if session.ended_at is None or timestamp_sort_key(iso) >= timestamp_sort_key(session.ended_at):
        session.ended_at = iso


def _consume_opencode_part_rows(rows, sessions: dict, pool: StringPool,
                                warnings: list[str], state_counts: dict) -> None:
    """Parse OpenCode legacy `part` or v2 `session_part` rows into sessions."""
    try:
        for line, raw_sid, data, time_created, part_type_col, call_id_col in rows:
            size = _payload_len(data)
            state_counts["total_bytes"] += size
            if state_counts["total_bytes"] > bounded.MAX_FILE_BYTES:
                warnings.insert(
                    0,
                    f"{LIMIT_WARNING} exceeded after {bounded.MAX_FILE_BYTES} bytes of OpenCode part data",
                )
                state_counts["limit_reached"] = True
                break
            session = sessions.get(_id(raw_sid))
            if not session:
                state_counts["unmatched"] += 1
                continue
            if size > bounded.MAX_LINE_BYTES:
                session.parse_warnings.append(
                    f"{LIMIT_WARNING} exceeded at row {line} (part bytes)"
                )
                continue
            session.event_count += 1
            _update_session_times(session, time_created)
            part = _object(data)
            if not part:
                session.parse_warnings.append(f"invalid part at row {line}")
                continue
            part_type = _text(part.get("type")) or _text(part_type_col)
            if part_type != "tool":
                continue
            tool_name = _tool_name(part.get("tool")) or _tool_name(part.get("name"))
            if not tool_name:
                session.parse_warnings.append(f"invalid tool name at row {line}")
                continue
            call_id = (
                _id(part.get("callID"))
                or _id(call_id_col)
                or _id(part.get("call_id"))
                or _id(part.get("id"))
            )
            state = _object(part.get("state"))
            tool_input = _object(state.get("input"), warnings=session.parse_warnings, line=line)
            result_text = _opencode_result_text(state)
            exit_code = _object(state.get("metadata")).get("exit")
            if tool_name.strip().lower() in ("patch", "apply_patch"):
                writes = _patch_writes(tool_input)
                if writes:
                    for write in writes:
                        call = _add(session, line, "Write", write, call_id, pool=pool)
                        call.result_text = result_text
                        call.record_status(state.get("status"), exit_code)
                        if call.result_text or call.outcome in ("completed", "failed", "denied"):
                            call.result_line = line
                    continue
            call = _add(session, line, tool_name, tool_input, call_id, pool=pool)
            call.result_text = result_text
            call.record_status(state.get("status"), exit_code)
            if call.result_text or call.outcome in ("completed", "failed", "denied"):
                call.result_line = line
    except sqlite3.Error as exc:
        warnings.append(f"Incomplete audit: could not read remaining OpenCode part rows: {exc}")


def _opencode_time_key(value):
    """Compare SQLite timestamps by UTC instant, leaving ties to schema order."""
    dt = parse_timestamp(value)
    return dt.isoformat(timespec="microseconds") if dt is not None else None


def opencode(path: Path) -> list[Session]:
    """Parse an OpenCode SQLite database (live local DB or standalone backup).

    Supports both legacy ``session``/``part`` tables and v2
    ``session_v2``/``session_message``/``session_part`` tables. Prefer
    ``mode=ro`` when a WAL/journal sidecar exists so committed frames are
    visible; use ``immutable=1`` for clean backups so opening them does not
    create journal/shm sidecars. Live reads are best-effort if OpenCode is
    writing concurrently.
    """
    resolved = path.resolve()
    live = any(Path(str(resolved) + ext).exists() for ext in ("-wal", "-journal"))
    uri = resolved.as_uri() + ("?mode=ro" if live else "?mode=ro&immutable=1")
    sessions = {}
    pool = StringPool()
    warnings = []
    duplicate_ids = set()
    invalid = 0
    state_counts = {"total_bytes": 0, "unmatched": 0, "limit_reached": False}
    with closing(sqlite3.connect(uri, uri=True)) as db:
        db.execute("PRAGMA trusted_schema=OFF")
        db.create_function("utc_instant", 1, _opencode_time_key)
        try:
            session_cols = _opencode_table_columns(db, "session")
            v2_cols = _opencode_table_columns(db, "session_v2")
        except sqlite3.Error as exc:
            raise ParseError(f"OpenCode database missing session table: {exc}") from exc
        if not session_cols and not v2_cols:
            raise ParseError("OpenCode database missing session table: no such table: session")
        if session_cols:
            invalid += _load_opencode_sessions(
                db, "session", session_cols, path, sessions, duplicate_ids, pool, warnings
            )
        if v2_cols:
            invalid += _load_opencode_sessions(
                db, "session_v2", v2_cols, path, sessions, duplicate_ids, pool, warnings
            )
        if invalid:
            warnings.append(f"skipped {invalid} OpenCode sessions with missing or invalid id")
        if duplicate_ids:
            warnings.append(f"skipped {len(duplicate_ids)} duplicate OpenCode session ids")
        if live:
            warnings.append(
                "read live OpenCode SQLite with WAL/journal; snapshot may race a concurrent writer"
            )
        try:
            part_cols = _opencode_table_columns(db, "part")
            sp_cols = _opencode_table_columns(db, "session_part")
            sm_cols = _opencode_table_columns(db, "session_message") if sp_cols else set()
        except sqlite3.Error as exc:
            raise ParseError(f"OpenCode database missing part table: {exc}") from exc
        if not part_cols and not sp_cols:
            warnings.append("OpenCode database missing part table: no such table: part")
        if part_cols and not state_counts["limit_reached"]:
            order = "utc_instant(time_created), rowid"
            select = "rowid, session_id, data, time_created, NULL AS part_type, NULL AS call_id"
            if "time_created" not in part_cols:
                order = "rowid"
                select = "rowid, session_id, data, NULL AS time_created, NULL AS part_type, NULL AS call_id"
                warnings.append("missing part.time_created; using rowid order")
            try:
                rows = db.execute(f"SELECT {select} FROM part ORDER BY {order}")
            except sqlite3.Error as exc:
                raise ParseError(f"OpenCode database missing part table: {exc}") from exc
            _consume_opencode_part_rows(rows, sessions, pool, warnings, state_counts)
        if sp_cols and not state_counts["limit_reached"]:
            join_sm = bool(sm_cols) and "id" in sm_cols and "message_id" in sp_cols
            if "session_id" in sp_cols and join_sm and "session_id" in sm_cols:
                sid_expr = "COALESCE(sp.session_id, sm.session_id)"
            elif "session_id" in sp_cols:
                sid_expr = "sp.session_id"
            elif join_sm and "session_id" in sm_cols:
                sid_expr = "sm.session_id"
            else:
                sid_expr = "NULL"
            if "time_created" in sp_cols and join_sm and "time_created" in sm_cols:
                tc_expr = "COALESCE(sp.time_created, sm.time_created)"
            elif "time_created" in sp_cols:
                tc_expr = "sp.time_created"
            elif join_sm and "time_created" in sm_cols:
                tc_expr = "sm.time_created"
            else:
                tc_expr = "NULL"
                warnings.append("missing session_part.time_created; using rowid order")
            order_terms = []
            if tc_expr != "NULL":
                order_terms.append(f"utc_instant({tc_expr})")
            if join_sm and "seq" in sm_cols:
                order_terms.append("sm.seq")
            if "ordinal" in sp_cols:
                order_terms.append("sp.ordinal")
            order_terms.append("sp.rowid")
            type_expr = "sp.type" if "type" in sp_cols else "NULL"
            call_id_expr = "sp.call_id" if "call_id" in sp_cols else "NULL"
            from_clause = (
                "session_part AS sp LEFT JOIN session_message AS sm ON sp.message_id = sm.id"
                if join_sm
                else "session_part AS sp"
            )
            try:
                rows = db.execute(
                    f"SELECT sp.rowid, {sid_expr}, sp.data, {tc_expr} AS time_created, "
                    f"{type_expr}, {call_id_expr} FROM {from_clause} "
                    f"ORDER BY {', '.join(order_terms)}"
                )
            except sqlite3.Error as exc:
                raise ParseError(f"OpenCode database missing session_part table: {exc}") from exc
            _consume_opencode_part_rows(rows, sessions, pool, warnings, state_counts)
    unmatched = state_counts["unmatched"]
    if unmatched:
        warnings.append(f"skipped {unmatched} OpenCode parts with unmatched session_id")
    ordered = sorted(
        sessions.values(),
        key=lambda session: (
            timestamp_sort_key(session.started_at),
            session.session_id or "",
            session.path,
        ),
    )
    if warnings:
        if ordered:
            ordered[0].parse_warnings[:0] = warnings
        elif invalid or duplicate_ids or any(w.startswith(LIMIT_WARNING) for w in warnings):
            raise ParseError("; ".join(warnings))
    return ordered
