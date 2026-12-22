"""Session discovery, loading, and analysis orchestration."""

from __future__ import annotations

import os
import sqlite3

import zstandard
from .parsers.agents import codex, opencode
from pathlib import Path

from .models import Finding, Session
from .parsers import ClaudeCodeParser, ParseError, detect_claude_code
from .policy import Policy
from .rules import run_rules

DEFAULT_CLAUDE_DIR = "~/.claude/projects"


def default_claude_dir() -> Path:
    return Path(os.path.expanduser(DEFAULT_CLAUDE_DIR))


def discover_claude_sessions(claude_dir: str | Path | None = None) -> list[Path]:
    """Return Claude Code transcript paths, newest first. Metadata only."""
    root = Path(os.path.expanduser(str(claude_dir or DEFAULT_CLAUDE_DIR)))
    if not root.is_dir():
        return []
    files = [p for p in root.rglob("*.jsonl") if p.is_file()]
    files.sort(key=lambda p: p.stat().st_mtime, reverse=True)
    return files


def expand_inputs(paths: list[str]) -> list[Path]:
    """Expand files and directories into transcript paths (deduplicated)."""
    result: list[Path] = []
    seen: set[str] = set()
    for raw in paths:
        p = Path(os.path.expanduser(raw))
        if not p.exists():
            raise FileNotFoundError(f"path not found: {raw}")
        candidates = sorted(f for f in p.rglob("*") if f.name.endswith((".jsonl", ".jsonl.zst")) or f.name == "opencode.db") if p.is_dir() else [p]
        if p.is_dir() and not candidates:
            raise FileNotFoundError(f"no supported transcripts under directory: {raw}")
        for child in candidates:
            if not child.is_file():
                continue
            key = str(child.resolve())
            if key in seen:
                continue
            seen.add(key)
            result.append(child)
    return result


def load_sessions(paths: list[str | Path]) -> tuple[list[Session], list[str]]:
    """Parse transcript paths into Sessions. Returns (sessions, warnings)."""
    parser = ClaudeCodeParser()
    sessions: list[Session] = []
    warnings: list[str] = []
    for raw in paths:
        p = Path(raw)
        try:
            if p.suffix.lower() in (".db", ".sqlite", ".sqlite3"):
                parsed = opencode(p)
            elif detect_claude_code(p):
                parsed = [parser.parse(p)]
            elif p.name.endswith((".jsonl", ".jsonl.zst")):
                parsed = [codex(p)]
            else:
                raise ParseError("unsupported transcript extension")
        except (ParseError, OSError, UnicodeError, sqlite3.Error, zstandard.ZstdError) as exc:
            detail = str(exc) if isinstance(exc, ParseError) else "invalid or unreadable transcript"
            warnings.append(f"skipped {p}: {detail}")
            continue
        for session in parsed:
            warnings.extend(f"{p}: {w}" for w in session.parse_warnings[:5])
            if len(session.parse_warnings) > 5:
                warnings.append(f"{p}: {len(session.parse_warnings) - 5} more parse warnings")
            sessions.append(session)
    return sessions, warnings


def analyze(
    paths: list[str | Path],
    policy: Policy | None = None,
    warnings: list[str] | None = None,
) -> tuple[list[Session], list[Finding], list[str]]:
    policy = policy or Policy()
    sessions, load_warnings = load_sessions(paths)
    all_warnings = list(warnings or []) + load_warnings
    findings = run_rules(sessions, policy)
    return sessions, findings, all_warnings
