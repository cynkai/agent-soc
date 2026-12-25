"""Read Codex rollouts and static OpenCode snapshots without executing tools."""

import json
import sqlite3
from contextlib import closing
from pathlib import Path

import zstandard

from ..models import Session
from . import bounded
from .bounded import LIMIT_WARNING, lines
from .base import (
    CallIndex,
    ParseError,
    ParsedCall,
    StringPool,
    parse_timestamp,
    retain_output,
    timestamp_sort_key,
)


def _object(value):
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
            return {}
    return value if isinstance(value, dict) else {}


def _text(value):
    return value if isinstance(value, str) else None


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


def _codex_lines(path, session):
    with path.open("rb") as raw:
        stream = _FrameReader(raw) if path.suffix == ".zst" else raw
        try:
            yield from lines(stream, session.parse_warnings)
        except (ParseError, zstandard.ZstdError):
            if not session.event_count:
                raise
            session.parse_warnings.insert(0, "Incomplete audit: damaged zstd frame")


def codex(path: Path) -> Session:
    session = Session("codex", str(path))
    pool = StringPool()
    directories = {}
    named_calls = CallIndex()
    calls = CallIndex()
    recognized = False
    for line, value in enumerate(_codex_lines(path, session), 1):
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
        if row.get("type") == "session_meta":
            recognized = True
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
            else:
                calls = CallIndex()
        if row.get("type") == "event_msg" and item.get("type") == "exec_command_end":
            call = calls.get(session.session_id, _text(item.get("call_id")))
            if call and call.tool_name == "Bash":
                call.record_status(item.get("status"), item.get("exit_code"))
            continue
        if row.get("type") != "response_item":
            continue
        kind = item.get("type")
        key = _text(item.get("call_id"))
        if kind in ("function_call", "custom_tool_call") and _text(item.get("name")):
            recognized = True
            args = item.get("arguments", item.get("input"))
            if item["name"] == "apply_patch":
                calls.add(session.session_id, key, None)
                patch = _object(args).get("patch", args)
                for header in (_text(patch) or "").splitlines():
                    if header.startswith(("*** Add File: ", "*** Update File: ", "*** Move to: ")):
                        _add(session, line, "Write", {"file_path": header.split(": ", 1)[1]}, key, timestamp)
                continue
            call = _add(session, line, item["name"], args, key, timestamp, pool)
            calls.add(session.session_id, key, call)
        elif kind in ("function_call_output", "custom_tool_call_output"):
            call = calls.get(session.session_id, key)
            output = _text(item.get("output")) or ""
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
    return session


def opencode(path: Path) -> list[Session]:
    """Parse an OpenCode SQLite database (live local DB or standalone backup).

    Prefer ``mode=ro`` when a WAL/journal sidecar exists so committed frames are
    visible; use ``immutable=1`` for clean backups so opening them does not
    create journal/shm sidecars. Live reads are best-effort if OpenCode is
    writing concurrently.
    """
    resolved = path.resolve()
    live = any(Path(str(resolved) + ext).exists() for ext in ("-wal", "-journal"))
    uri = resolved.as_uri() + ("?mode=ro" if live else "?mode=ro&immutable=1")
    sessions = {}
    pool = StringPool()
    with closing(sqlite3.connect(uri, uri=True)) as db:
        db.execute("PRAGMA trusted_schema=OFF")
        try:
            columns = {r[1].lower() for r in db.execute("PRAGMA table_info(session)")}
            directory = "directory" if "directory" in columns else "NULL"
            rows = list(db.execute(f"SELECT id, {directory} FROM session"))
        except sqlite3.Error as exc:
            raise ParseError(f"OpenCode database missing session table: {exc}") from exc
        warnings = []
        if directory == "NULL":
            warnings.append("missing session.directory; workspace unknown")
        duplicate_ids = set()
        invalid = 0
        for raw_sid, cwd in rows:
            sid = _id(raw_sid)
            if sid is None:
                invalid += 1
                continue
            if sid in sessions or sid in duplicate_ids:
                duplicate_ids.add(sid)
                sessions.pop(sid, None)
                continue
            session = Session("opencode", str(path), sid, _text(cwd))
            sessions[sid] = session
        if invalid:
            warnings.append(f"skipped {invalid} OpenCode sessions with missing or invalid id")
        if duplicate_ids:
            warnings.append(f"skipped {len(duplicate_ids)} duplicate OpenCode session ids")
        if live:
            warnings.append(
                "read live OpenCode SQLite with WAL/journal; snapshot may race a concurrent writer"
            )
        try:
            columns = {r[1].lower() for r in db.execute("PRAGMA table_info(part)")}
        except sqlite3.Error as exc:
            raise ParseError(f"OpenCode database missing part table: {exc}") from exc
        unmatched = 0
        if not columns:
            warnings.append("OpenCode database missing part table: no such table: part")
        else:
            order = "time_created, rowid"
            select = "rowid, session_id, data, time_created"
            if "time_created" not in columns:
                order = "rowid"
                select = "rowid, session_id, data, NULL AS time_created"
                warnings.append("missing part.time_created; using rowid order")
            try:
                rows = db.execute(f"SELECT {select} FROM part ORDER BY {order}")
            except sqlite3.Error as exc:
                raise ParseError(f"OpenCode database missing part table: {exc}") from exc
            total_bytes = 0
            try:
                for line, raw_sid, data, time_created in rows:
                    size = _payload_len(data)
                    total_bytes += size
                    if total_bytes > bounded.MAX_FILE_BYTES:
                        warnings.insert(
                            0,
                            f"{LIMIT_WARNING} exceeded after {bounded.MAX_FILE_BYTES} bytes of OpenCode part data",
                        )
                        break
                    session = sessions.get(_id(raw_sid))
                    if not session:
                        unmatched += 1
                        continue
                    if size > bounded.MAX_LINE_BYTES:
                        session.parse_warnings.append(
                            f"{LIMIT_WARNING} exceeded at row {line} (part bytes)"
                        )
                        continue
                    session.event_count += 1
                    if time_created is not None:
                        dt = parse_timestamp(time_created)
                        if dt is not None:
                            iso = dt.strftime("%Y-%m-%dT%H:%M:%S.%f").rstrip("0").rstrip(".") + "Z"
                            if session.started_at is None:
                                session.started_at = iso
                            session.ended_at = iso
                    part = _object(data)
                    if not part:
                        session.parse_warnings.append(f"invalid part at row {line}")
                    if part.get("type") != "tool" or not _text(part.get("tool")):
                        continue
                    state = _object(part.get("state"))
                    call = _add(session, line, part["tool"], state.get("input"), part.get("callID"), pool=pool)
                    call.result_text = _text(state.get("output")) or ""
                    call.record_status(state.get("status"), _object(state.get("metadata")).get("exit"))
                    if call.result_text or call.outcome in ("completed", "failed", "denied"):
                        call.result_line = line
            except sqlite3.Error as exc:
                warnings.append(f"Incomplete audit: could not read remaining OpenCode part rows: {exc}")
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
