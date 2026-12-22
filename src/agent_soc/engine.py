"""Session discovery, loading, and analysis orchestration."""

from __future__ import annotations

import os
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
        candidates = sorted(p.rglob("*.jsonl")) if p.is_dir() else [p]
        if p.is_dir() and not candidates:
            raise FileNotFoundError(f"no .jsonl transcripts under directory: {raw}")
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
        if p.suffix.lower() == ".zst":
            warnings.append(f"skipped {p}: compressed .zst transcripts are not supported in v0.1")
            continue
        if p.suffix.lower() != ".jsonl":
            warnings.append(f"skipped {p}: only .jsonl transcripts are supported in v0.1")
            continue
        if not detect_claude_code(p):
            warnings.append(f"skipped {p}: not recognized as a Claude Code JSONL transcript")
            continue
        try:
            session = parser.parse(p)
        except ParseError as exc:
            warnings.append(f"skipped {p}: {exc}")
            continue
        if session.parse_warnings:
            for warning in session.parse_warnings[:5]:
                warnings.append(f"{p}: {warning}")
            if len(session.parse_warnings) > 5:
                warnings.append(
                    f"{p}: {len(session.parse_warnings) - 5} more parse warnings"
                )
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
