"""Metadata-only transcript discovery shared by CLI and MCP."""

import stat
from datetime import datetime, timezone
from pathlib import Path

from .redact import compact_path

SOURCES = ("claude-code", "codex", "all")


def list_sessions(claude_dir: str | Path, *, source: str = "claude-code",
                  codex_dir: str = "~/.codex/sessions", search: str = "",
                  limit: int = 20) -> list[dict]:
    if source not in SOURCES:
        raise ValueError("invalid session source")
    if not isinstance(search, str) or not isinstance(codex_dir, str) or not codex_dir.strip():
        raise ValueError("expected string search and nonempty codex_dir")
    needle = search.casefold()
    roots = {"claude-code": Path(claude_dir), "codex": Path(codex_dir).expanduser()}
    matches = []
    for agent, root in roots.items():
        if source not in ("all", agent):
            continue
        suffixes = (".jsonl", ".jsonl.zst") if agent == "codex" else (".jsonl",)
        for path in root.rglob("*"):
            if not path.name.endswith(suffixes):
                continue
            display = compact_path(str(path))
            if needle not in display.casefold():
                continue
            try:
                info = path.lstat()
            except OSError:
                continue
            if stat.S_ISREG(info.st_mode):
                matches.append((info.st_mtime_ns, display, agent, info.st_size))
    matches.sort(key=lambda row: (-row[0], row[1], row[2]))
    return [
        {
            "transcript": path,
            "source": agent,
            "bytes": size,
            "modified_at": datetime.fromtimestamp(
                modified // 1_000_000_000, tz=timezone.utc
            ).strftime("%Y-%m-%dT%H:%M:%SZ"),
        }
        for modified, path, agent, size in matches[:limit if limit > 0 else None]
    ]
