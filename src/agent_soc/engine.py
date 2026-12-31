"""Session discovery, loading, and analysis orchestration."""

from __future__ import annotations

import errno
import os
import sqlite3
import stat
from collections.abc import Iterator
from dataclasses import dataclass

import zstandard
from pathlib import Path

from .catalog import (
    DEFAULT_CLAUDE_DIR,
    default_claude_dir,
    default_codex_dir,
    default_opencode_db,
    discover_claude_sessions,
    discover_codex_sessions,
    discover_latest,
    discover_opencode_dbs,
    file_identity,
    is_workflow_journal,
)
from .custom_rules import run_policy_rules
from .models import Finding, Session
from .parsers import ClaudeCodeParser, ParseError, detect_claude_code
from .parsers.agents import codex, opencode
from .parsers.bounded import LIMIT_WARNING
from .parsers.cline import cline, detect_cline
from .parsers.copilot_cli import copilot, detect_copilot
from .parsers.gemini_cli import detect_gemini, gemini, maybe_gemini_document
from .policy import Policy

__all__ = [
    "DEFAULT_CLAUDE_DIR",
    "analyze",
    "default_claude_dir",
    "default_codex_dir",
    "default_opencode_db",
    "discover_claude_sessions",
    "discover_codex_sessions",
    "discover_latest",
    "discover_opencode_dbs",
    "expand_inputs",
    "iter_sessions",
    "load_sessions",
]


def _inside_root(root: Path, path: Path) -> bool:
    try:
        path.resolve().relative_to(root)
    except (OSError, ValueError):
        return False
    return True


class InputDiscoveryError(FileNotFoundError):
    """A path-free discovery diagnostic safe to display to MCP clients."""


def _supported_name(path: Path) -> bool:
    return (
        path.name.endswith((".jsonl", ".jsonl.zst"))
        or path.name == "api_conversation_history.json"
        or path.suffix.lower() in (".db", ".sqlite", ".sqlite3")
    )


def _unrelated_json(path: Path) -> bool:
    """Whether a .json file found in a folder is clearly not a recording."""
    if path.name == "api_conversation_history.json":
        return False
    try:
        return path.suffix == ".json" and not maybe_gemini_document(path)
    except OSError:
        return False  # report an unreadable file instead of hiding it


def expand_inputs(paths: list[str]) -> list[Path]:
    """Expand files and directories into transcript paths (deduplicated)."""
    result: list[Path] = []
    positions: dict[tuple[int, int] | str, int] = {}
    for raw in paths:
        p = Path(os.path.expanduser(raw))
        if not p.exists():
            raise InputDiscoveryError("path not found. Check the transcript path.")
        is_link = p.is_symlink()
        is_dir = p.is_dir()
        if is_link and is_dir:
            raise InputDiscoveryError("refusing to scan symlinked directory. Use the real directory.")
        directory = is_dir
        if directory:
            try:
                root = p.resolve()
            except OSError as exc:
                raise InputDiscoveryError("path not found. Check the transcript path.") from exc
            candidates = []
            for dirpath, dirnames, filenames in os.walk(p, followlinks=False, onerror=lambda e: None):
                dirnames[:] = sorted(dirnames)
                for name in sorted(filenames):
                    if (name.endswith((".jsonl", ".jsonl.zst")) or name == "opencode.db"
                            or name == "api_conversation_history.json"
                            or (name.startswith("session-") and name.endswith(".json"))):
                        candidates.append(Path(dirpath) / name)
            candidates.sort()
        else:
            root = None
            candidates = [p]
        found = False
        for child in candidates:
            try:
                info = child.stat()
            except OSError as exc:
                if directory and (
                    isinstance(exc, PermissionError)
                    or exc.errno in (errno.ENOENT, errno.ENOTDIR, errno.ELOOP, errno.EACCES, errno.EPERM)
                ):
                    continue
                raise
            if not stat.S_ISREG(info.st_mode):
                continue
            if directory and (
                not _inside_root(root, child) or _unrelated_json(child) or is_workflow_journal(child)
            ):
                continue
            found = True
            key = file_identity(child, info)
            if key in positions:
                # Keep the slot, but don't let an unknown suffix hide a parseable alias.
                index = positions[key]
                if not _supported_name(result[index]) and _supported_name(child):
                    result[index] = child
                continue
            positions[key] = len(result)
            result.append(child)
        if directory and not found:
            raise InputDiscoveryError(
                "no supported transcripts under directory. Check for .jsonl, .jsonl.zst, "
                "Gemini CLI session-*.json or opencode.db files."
            )
    return result


@dataclass
class ScanDiagnostics:
    """Coverage facts independent of paths and formatted warning text."""

    skipped_files: int = 0
    partial_records: bool = False
    read_limit: bool = False


def iter_sessions(
    paths: list[str | Path], warnings: list[str] | None = None,
    *, diagnostics: ScanDiagnostics | None = None,
) -> Iterator[Session]:
    """Parse each physical file once and yield all its sessions, collecting warnings.

    Callers that only need one session at a time (such as replay rendering) can
    keep peak memory to the largest single session instead of the whole input.
    """
    parser = ClaudeCodeParser()
    seen: set[tuple[int, int] | str] = set()
    for raw in paths:
        p = Path(raw)
        try:
            key = file_identity(p, p.stat())
            if key in seen:
                continue
            if p.suffix.lower() in (".db", ".sqlite", ".sqlite3"):
                parsed = opencode(p)
                if not parsed:
                    raise ParseError("no sessions in database")
            elif detect_cline(p):
                parsed = [cline(p)]
            elif detect_gemini(p):
                parsed = [gemini(p)]
            elif detect_copilot(p):
                parsed = [copilot(p)]
            elif detect_claude_code(p):
                parsed = [parser.parse(p)]
            elif p.name.endswith((".jsonl", ".jsonl.zst")):
                parsed = [codex(p)]
            else:
                raise ParseError("unsupported transcript extension")
        except (ParseError, OSError, UnicodeError, sqlite3.Error, zstandard.ZstdError) as exc:
            detail = str(exc) if isinstance(exc, ParseError) else "invalid or unreadable transcript"
            if diagnostics is not None:
                diagnostics.skipped_files += 1
                diagnostics.read_limit |= detail.startswith(LIMIT_WARNING)
            if warnings is not None:
                warnings.append(f"skipped {p}: {detail}")
            continue
        # A failed parse must not hide a later alias with a supported extension.
        seen.add(key)
        for session in parsed:
            if diagnostics is not None and session.parse_warnings:
                diagnostics.partial_records = True
                diagnostics.read_limit |= any(
                    w.startswith(LIMIT_WARNING) for w in session.parse_warnings
                )
            if warnings is not None:
                warnings.extend(f"{p}: {w}" for w in session.parse_warnings[:5])
                if len(session.parse_warnings) > 5:
                    warnings.append(f"{p}: {len(session.parse_warnings) - 5} more parse warnings")
            yield session


def load_sessions(
    paths: list[str | Path], *, diagnostics: ScanDiagnostics | None = None
) -> tuple[list[Session], list[str]]:
    """Parse transcript paths into Sessions. Returns (sessions, warnings)."""
    warnings: list[str] = []
    return list(iter_sessions(paths, warnings, diagnostics=diagnostics)), warnings


def analyze(
    paths: list[str | Path],
    policy: Policy | None = None,
    warnings: list[str] | None = None,
    *, diagnostics: ScanDiagnostics | None = None,
    keep_outputs: bool = True,
) -> tuple[list[Session], list[Finding], list[str]]:
    """Parse and check sessions one at a time.

    Tool outputs usually outweigh everything else in a transcript. A caller
    that only reports on the sessions can pass ``keep_outputs=False`` to drop
    each session's outputs as soon as the rules have seen them.
    """
    sessions: list[Session] = []
    all_warnings = list(warnings or [])

    def parsed() -> Iterator[Session]:
        for session in iter_sessions(paths, all_warnings, diagnostics=diagnostics):
            yield session
            if not keep_outputs:
                for call in session.tool_calls:
                    call.result_text = ""
            sessions.append(session)

    findings = run_policy_rules(parsed(), policy or Policy())
    return sessions, findings, all_warnings
