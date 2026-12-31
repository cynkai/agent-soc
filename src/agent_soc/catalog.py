"""Metadata-only transcript discovery shared by CLI and MCP."""

from __future__ import annotations

import os
import re
import stat
import sys
import time as _time
from collections.abc import Mapping
from datetime import datetime, timedelta, timezone
from pathlib import Path

from .redact import compact_path, mask_credentials

SOURCES = ("claude-code", "codex", "opencode", "gemini", "copilot", "cline", "all")
SOURCE_ALIASES = {
    "claude": "claude-code",
    "claude_code": "claude-code",
    "claude-code": "claude-code",
    "gemini": "gemini",
    "copilot": "copilot",
    "codex": "codex",
    "opencode": "opencode",
    "open-code": "opencode",
    "open_code": "opencode",
    "all": "all",
    "cline": "cline",
}
DEFAULT_CLAUDE_DIR = "~/.claude/projects"
DEFAULT_GEMINI_DIR = "~/.gemini/tmp"
DEFAULT_COPILOT_DIR = "~/.copilot/session-state"
DEFAULT_CODEX_DIR = "~/.codex/sessions"
DEFAULT_OPENCODE_DB = "~/.local/share/opencode/opencode.db"


def default_claude_dir() -> Path:
    return Path(os.path.expanduser(DEFAULT_CLAUDE_DIR))


def default_codex_dir() -> Path:
    return Path(os.path.expanduser(DEFAULT_CODEX_DIR))


def _cline_dir_for(
    platform: str, environ: Mapping[str, str], home: Path
) -> Path:
    """Return the VS Code Code globalStorage directory for the platform."""
    if platform == "darwin":
        return home / "Library" / "Application Support" / "Code" / "User" / "globalStorage"
    if platform.startswith("win"):
        appdata = environ.get("APPDATA", "").strip()
        base = Path(os.path.expanduser(appdata)) if appdata else home / "AppData" / "Roaming"
        if not base.is_absolute():
            base = home / "AppData" / "Roaming"
        return base / "Code" / "User" / "globalStorage"
    config_home = environ.get("XDG_CONFIG_HOME", "").strip()
    base = Path(os.path.expanduser(config_home)) if config_home else home / ".config"
    if not base.is_absolute():
        base = home / ".config"
    return base / "Code" / "User" / "globalStorage"


def default_cline_dir() -> Path:
    home = Path(os.path.expanduser("~"))
    return _cline_dir_for(sys.platform, os.environ, home)


def _resolve_cline_dir(cline_dir: str | Path | None) -> Path:
    if cline_dir:
        return Path(os.path.expanduser(str(cline_dir)))
    return default_cline_dir()


def default_opencode_db() -> Path:
    """Prefer the live OpenCode SQLite path when present on this machine."""
    xdg = os.environ.get("XDG_DATA_HOME")
    candidates: list[Path] = []
    if xdg and xdg.strip():
        xdg_path = Path(os.path.expanduser(xdg.strip()))
        if xdg_path.is_absolute():
            candidates.append(xdg_path / "opencode" / "opencode.db")
    candidates.append(Path(os.path.expanduser(DEFAULT_OPENCODE_DB)))
    for path in candidates:
        if path.is_file():
            return path
    return candidates[0]


def _has_type(path: Path, kind: int) -> bool:
    try:
        return stat.S_IFMT(path.stat().st_mode) == kind
    except OSError:
        return False



def is_workflow_journal(path: Path) -> bool:
    """Whether a file only lists the agents of a Claude Code workflow.

    Each of these agents has a transcript of its own.
    """
    return path.name == "journal.jsonl" and path.parent.parent.name == "workflows"


def _iter_files(root: Path, *, suffixes: tuple[str, ...] | None = None, names: tuple[str, ...] | None = None) -> list[Path]:
    """Return regular files under root, skipping symlink escapes and unreadable entries."""
    if not _has_type(root, stat.S_IFDIR):
        return []
    # A symlinked root directory can redirect discovery outside the allowed root.
    if root.is_symlink():
        return []
    try:
        root_resolved = root.resolve()
    except OSError:
        return []
    found: list[Path] = []
    # os.walk does not follow symlinked dirs; we still validate each file target.
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames[:] = sorted(dirnames)
        for name in sorted(filenames):
            if suffixes is not None and not name.endswith(suffixes):
                continue
            if names is not None and name not in names:
                continue
            path = Path(dirpath) / name
            if is_workflow_journal(path):
                continue
            try:
                info = path.stat()
            except OSError:
                continue
            if not stat.S_ISREG(info.st_mode):
                continue
            try:
                resolved = path.resolve()
                resolved.relative_to(root_resolved)
            except (OSError, ValueError):
                continue
            found.append(path)
    return found


def file_identity(path: Path, info: os.stat_result) -> tuple[int, int] | str:
    """Match hard links too, falling back to resolved paths without inode support."""
    return (info.st_dev, info.st_ino) if info.st_ino else str(path.resolve())


def _mtime_ns(path: Path) -> int:
    try:
        return path.lstat().st_mtime_ns
    except OSError:
        return 0


def _filter_by_time(
    paths: list[Path], *, since_ns: int | None = None, until_ns: int | None = None
) -> list[Path]:
    if since_ns is None and until_ns is None:
        return paths
    kept: list[Path] = []
    for path in paths:
        mtime_ns = _mtime_ns(path)
        if since_ns is not None and mtime_ns < since_ns:
            continue
        if until_ns is not None and mtime_ns > until_ns:
            continue
        kept.append(path)
    return kept


def discover_claude_sessions(
    claude_dir: str | Path | None = None,
    *,
    since_ns: int | None = None,
    until_ns: int | None = None,
) -> list[Path]:
    """Return Claude Code transcript paths, newest first. Metadata only."""
    root = Path(os.path.expanduser(str(claude_dir or DEFAULT_CLAUDE_DIR)))
    files = _iter_files(root, suffixes=(".jsonl",))
    files.sort(key=lambda p: (_mtime_ns(p), str(p)), reverse=True)
    return _filter_by_time(files, since_ns=since_ns, until_ns=until_ns)


def discover_codex_sessions(
    codex_dir: str | Path | None = None,
    *,
    since_ns: int | None = None,
    until_ns: int | None = None,
) -> list[Path]:
    """Return Codex rollout paths (JSONL / JSONL.zst), newest first."""
    root = Path(os.path.expanduser(str(codex_dir or DEFAULT_CODEX_DIR)))
    files = _iter_files(root, suffixes=(".jsonl", ".jsonl.zst"))
    files.sort(key=lambda p: (_mtime_ns(p), str(p)), reverse=True)
    return _filter_by_time(files, since_ns=since_ns, until_ns=until_ns)


def discover_gemini_sessions(
    gemini_dir: str | Path | None = None,
    *,
    since_ns: int | None = None,
    until_ns: int | None = None,
) -> list[Path]:
    root = Path(os.path.expanduser(str(gemini_dir or DEFAULT_GEMINI_DIR)))
    files = _iter_files(root, suffixes=(".json", ".jsonl"))
    found = [
        p for p in files
        if p.name.startswith("session-")
        or (p.suffix == ".jsonl" and p.parent.parent.name == "chats")
    ]
    return _filter_by_time(found, since_ns=since_ns, until_ns=until_ns)



def discover_copilot_sessions(
    copilot_dir: str | Path | None = None,
    *,
    since_ns: int | None = None,
    until_ns: int | None = None,
) -> list[Path]:
    """Return Copilot event logs, preferring the active head over rotated archives."""
    root = Path(os.path.expanduser(str(copilot_dir or DEFAULT_COPILOT_DIR)))
    found = [p for p in _iter_files(root, suffixes=(".jsonl",))
             if re.fullmatch(r"events(?:\.\d+)?\.jsonl", p.name)]
    heads = {p.parent for p in found if p.name == "events.jsonl"}
    files = [p for p in found if p.name == "events.jsonl" or p.parent not in heads]
    return _filter_by_time(files, since_ns=since_ns, until_ns=until_ns)


OPENCODE_DB_SUFFIXES = (".db", ".sqlite", ".sqlite3")

_SINCE_RE = re.compile(r"\A(\d+)([hdw])\Z")
_SINCE_DATE_RE = re.compile(r"\A(\d{4})-(\d{2})-(\d{2})\Z")
_SINCE_MAX = {"h": 24 * 366 * 200, "d": 366 * 200, "w": 53 * 200}


def discover_cline_sessions(
    cline_dir: str | Path | None = None,
    *,
    since_ns: int | None = None,
    until_ns: int | None = None,
) -> list[Path]:
    """Return Cline/Roo api_conversation_history.json paths, newest first.

    Searches under the Code globalStorage directory for
    ``api_conversation_history.json`` files nested under ``tasks/`` folders.
    """
    root = _resolve_cline_dir(cline_dir)
    candidates: list[Path] = []
    # Walk the globalStorage tree and find api_conversation_history.json files
    # that are inside a tasks/ subdirectory.
    try:
        for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
            dirnames[:] = sorted(dirnames)
            for name in sorted(filenames):
                if name == "api_conversation_history.json":
                    path = Path(dirpath) / name
                    # Check that this file is inside a tasks/ directory
                    parts = path.relative_to(root).parts
                    if len(parts) >= 3 and parts[1] == "tasks":
                        candidates.append(path)
    except OSError:
        return []
    candidates.sort(key=lambda p: (_mtime_ns(p), str(p)), reverse=True)
    return _filter_by_time(candidates, since_ns=since_ns, until_ns=until_ns)
_SINCE_SECONDS = {"h": 3600, "d": 86400, "w": 604800}


def _parse_time_cutoff(
    value: str, *, now: datetime | None = None, label: str, end_of_day: bool
) -> int:
    if not isinstance(value, str):
        raise ValueError(f"invalid {label} value")
    match = _SINCE_RE.match(value)
    if match:
        amount = int(match.group(1))
        unit = match.group(2)
        if amount <= 0 or amount > _SINCE_MAX[unit]:
            raise ValueError(f"invalid {label} value")
        if now is None:
            now = datetime.now().astimezone()
        cutoff = now.timestamp() - amount * _SINCE_SECONDS[unit]
        return int(cutoff * 1_000_000_000)
    match = _SINCE_DATE_RE.match(value)
    if match:
        year, month, day = (int(match.group(1)), int(match.group(2)), int(match.group(3)))
        try:
            datetime(year, month, day)
        except ValueError:
            raise ValueError(f"invalid {label} value") from None
        try:
            if end_of_day:
                next_day = datetime(year, month, day) + timedelta(days=1)
                cutoff = _time.mktime(
                    (next_day.year, next_day.month, next_day.day, 0, 0, 0, -1, -1, -1)
                )
                return int(cutoff * 1_000_000_000) - 1
            cutoff = _time.mktime((year, month, day, 0, 0, 0, -1, -1, -1))
        except (OverflowError, OSError, ValueError):
            raise ValueError(f"invalid {label} value") from None
        return int(cutoff * 1_000_000_000)
    raise ValueError(f"invalid {label} value")


def parse_since(value: str, *, now: datetime | None = None) -> int:
    """Parse --since value to an inclusive cutoff in epoch nanoseconds.

    Accepts a duration like 24h, 7d, 2w, or a local calendar date like 2026-12-20
    (midnight at the start of that day in local time).
    """
    return _parse_time_cutoff(value, now=now, label="--since", end_of_day=False)


def parse_until(value: str, *, now: datetime | None = None) -> int:
    """Parse --until value to an inclusive cutoff in epoch nanoseconds.

    Accepts a duration like 24h, 7d, 2w, or a local calendar date like 2026-12-20
    (end of that day in local time). Sessions modified on or before the cutoff
    are selected.
    """
    return _parse_time_cutoff(value, now=now, label="--until", end_of_day=True)


def resolve_opencode_db_paths(opencode_db: str | Path | None = None) -> list[Path]:
    """Resolve OpenCode SQLite path(s) for listing and latest scans.

    Accepts a concrete DB file, a directory of backups (searches for
    ``*.db``, ``*.sqlite``, and ``*.sqlite3``), or the default live path under
    ``XDG_DATA_HOME`` / ``~/.local/share/opencode/opencode.db``.
    """
    raw = Path(os.path.expanduser(str(opencode_db))) if opencode_db is not None else default_opencode_db()
    if _has_type(raw, stat.S_IFREG):
        return [raw]
    if _has_type(raw, stat.S_IFDIR):
        found = [
            p for p in _iter_files(raw)
            if p.name.lower().endswith(OPENCODE_DB_SUFFIXES)
        ]
        found.sort(key=lambda p: (_mtime_ns(p), str(p)), reverse=True)
        return found
    return []


def discover_opencode_dbs(
    opencode_db: str | Path | None = None,
    *,
    since_ns: int | None = None,
    until_ns: int | None = None,
) -> list[Path]:
    """Return OpenCode SQLite DB paths, newest first."""
    return _filter_by_time(resolve_opencode_db_paths(opencode_db), since_ns=since_ns, until_ns=until_ns)


def normalize_source(source: str) -> str:
    """Normalize a session source name, accepting common aliases."""
    if not isinstance(source, str):
        raise ValueError("invalid session source")
    normalized = SOURCE_ALIASES.get(source.strip().casefold())
    if normalized is None:
        raise ValueError("invalid session source")
    return normalized


def discover_latest(
    *,
    source: str = "claude-code",
    claude_dir: str | Path | None = None,
    codex_dir: str | Path | None = None,
    gemini_dir: str | Path | None = None,
    copilot_dir: str | Path | None = None,
    cline_dir: str | Path | None = None,
    opencode_db: str | Path | None = None,
    since_ns: int | None = None,
    until_ns: int | None = None,
) -> list[Path]:
    """Return newest transcript/DB paths for ``scan --latest`` / MCP ``scan_latest``."""
    source = normalize_source(source)
    found: list[Path] = []
    if source in ("claude-code", "all"):
        found.extend(discover_claude_sessions(claude_dir))
    if source in ("codex", "all"):
        found.extend(discover_codex_sessions(codex_dir))
    if source in ("gemini", "all"):
        found.extend(discover_gemini_sessions(gemini_dir))
    if source in ("copilot", "all"):
        found.extend(discover_copilot_sessions(copilot_dir))
    if source in ("cline", "all"):
        root = _resolve_cline_dir(cline_dir)
        found.extend(discover_cline_sessions(root))
    if source in ("opencode", "all"):
        found.extend(discover_opencode_dbs(opencode_db))
    # Deduplicate while preserving newest-first order.
    seen: set[tuple[int, int] | str] = set()
    ordered: list[tuple[int, str, Path]] = []
    for path in found:
        try:
            key = file_identity(path, path.stat())
            resolved = str(path.resolve())
        except OSError:
            continue
        if key in seen:
            continue
        seen.add(key)
        mtime_ns = _mtime_ns(path)
        if since_ns is not None and mtime_ns < since_ns:
            continue
        if until_ns is not None and mtime_ns > until_ns:
            continue
        ordered.append((mtime_ns, resolved, path))
    ordered.sort(key=lambda row: (-row[0], row[1]))
    return [path for _, _, path in ordered]


def list_sessions(
    claude_dir: str | Path,
    *,
    source: str = "claude-code",
    codex_dir: str = DEFAULT_CODEX_DIR,
    gemini_dir: str = DEFAULT_GEMINI_DIR,
    copilot_dir: str = DEFAULT_COPILOT_DIR,
    opencode_db: str | None = None,
    cline_dir: str | None = None,
    search: str = "",
    limit: int = 20,
    since_ns: int | None = None,
    until_ns: int | None = None,
) -> list[dict]:
    source = normalize_source(source)
    if not isinstance(search, str):
        raise ValueError("expected string search")
    if isinstance(limit, bool) or not isinstance(limit, int) or limit <= 0:
        raise ValueError("limit must be a positive integer")
    if source in ("claude-code", "all") and not isinstance(claude_dir, (str, Path)):
        raise ValueError("expected claude_dir path")
    if source in ("codex", "all"):
        if not isinstance(codex_dir, str) or not codex_dir.strip():
            raise ValueError("expected nonempty codex_dir string")
    if source in ("gemini", "all"):
        if not isinstance(gemini_dir, str) or not gemini_dir.strip():
            raise ValueError("expected nonempty gemini_dir string")
    if source in ("copilot", "all"):
        if not isinstance(copilot_dir, str) or not copilot_dir.strip():
            raise ValueError("expected nonempty copilot_dir string")
    if source in ("opencode", "all"):
        if opencode_db is not None and (not isinstance(opencode_db, str) or not opencode_db.strip()):
            raise ValueError("expected nonempty opencode_db string when provided")
    if source in ("cline", "all") and cline_dir is not None:
        if not isinstance(cline_dir, (str, Path)) or not str(cline_dir).strip():
            raise ValueError("expected nonempty cline_dir string when provided")

    needle = search.casefold()
    best: dict[tuple[int, int] | str, tuple[int, str, str, int]] = {}

    def _add_file(path: Path, agent: str) -> None:
        raw = str(path)
        display = mask_credentials(compact_path(raw))
        if needle and needle not in display.casefold():
            return
        try:
            info = path.stat()
        except OSError:
            return
        if not stat.S_ISREG(info.st_mode):
            return
        try:
            mtime_ns = path.lstat().st_mtime_ns
        except OSError:
            mtime_ns = info.st_mtime_ns
        if since_ns is not None and mtime_ns < since_ns:
            return
        if until_ns is not None and mtime_ns > until_ns:
            return
        key = file_identity(path, info)
        # Rank aliases by the same key as the global limit, independent of traversal.
        candidate = (-mtime_ns, display, agent, info.st_size)
        if key not in best or candidate < best[key]:
            best[key] = candidate

    if source in ("claude-code", "all"):
        root = Path(os.path.expanduser(str(claude_dir)))
        for path in _iter_files(root, suffixes=(".jsonl",)):
            _add_file(path, "claude-code")

    if source in ("codex", "all"):
        root = Path(os.path.expanduser(str(codex_dir)))
        for path in _iter_files(root, suffixes=(".jsonl", ".jsonl.zst")):
            _add_file(path, "codex")

    if source in ("gemini", "all"):
        for path in discover_gemini_sessions(gemini_dir):
            _add_file(path, "gemini")
    if source in ("copilot", "all"):
        for path in discover_copilot_sessions(copilot_dir):
            _add_file(path, "copilot")
    if source in ("opencode", "all"):
        for path in resolve_opencode_db_paths(opencode_db):
            _add_file(path, "opencode")
    if source in ("cline", "all"):
        root = _resolve_cline_dir(cline_dir)
        for path in discover_cline_sessions(root):
            _add_file(path, "cline")

    matches = sorted(best.values(), key=lambda row: row[:3])
    return [
        {
            "transcript": path,
            "source": agent,
            "bytes": size,
            "modified_at": datetime.fromtimestamp(
                -negative_mtime_ns // 1_000_000_000, tz=timezone.utc
            ).strftime("%Y-%m-%dT%H:%M:%SZ"),
        }
        for negative_mtime_ns, path, agent, size in matches[:limit]
    ]
