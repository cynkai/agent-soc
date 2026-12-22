from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any, Callable

import pytest

SRC = Path(__file__).resolve().parent.parent / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

FIXTURES = Path(__file__).resolve().parent / "fixtures"


def _write_transcript(
    path: Path,
    calls: list[dict[str, Any]],
    cwd: str,
    session_id: str = "sess-test-0001",
) -> Path:
    """Write a minimal synthetic Claude Code JSONL transcript.

    Each item in `calls` is:
      {"tool": name, "input": {...}, "result": str|None, "is_error": bool}
    """
    lines: list[str] = []
    lines.append(
        json.dumps(
            {
                "type": "user",
                "sessionId": session_id,
                "cwd": cwd,
                "timestamp": "2026-01-01T00:00:00.000Z",
                "uuid": "u-0000",
                "message": {"role": "user", "content": "synthetic prompt"},
            }
        )
    )
    for i, call in enumerate(calls, start=1):
        tid = f"tu-{i:03d}"
        lines.append(
            json.dumps(
                {
                    "type": "assistant",
                    "sessionId": session_id,
                    "cwd": cwd,
                    "timestamp": f"2026-01-01T00:00:{i:02d}.000Z",
                    "uuid": f"a-{i:04d}",
                    "message": {
                        "role": "assistant",
                        "content": [
                            {
                                "type": "tool_use",
                                "id": tid,
                                "name": call["tool"],
                                "input": call.get("input", {}),
                            }
                        ],
                    },
                }
            )
        )
        if "result" in call and call["result"] is not None:
            lines.append(
                json.dumps(
                    {
                        "type": "user",
                        "sessionId": session_id,
                        "cwd": cwd,
                        "timestamp": f"2026-01-01T00:01:{i:02d}.000Z",
                        "uuid": f"r-{i:04d}",
                        "message": {
                            "role": "user",
                            "content": [
                                {
                                    "type": "tool_result",
                                    "tool_use_id": tid,
                                    "content": call["result"],
                                    "is_error": bool(call.get("is_error", False)),
                                }
                            ],
                        },
                    }
                )
            )
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return path


@pytest.fixture
def make_transcript(tmp_path: Path) -> Callable[..., Path]:
    counter = {"n": 0}

    def _make(calls: list[dict[str, Any]], cwd: str | None = None, name: str | None = None) -> Path:
        counter["n"] += 1
        cwd_path = Path(cwd) if cwd else tmp_path / "ws"
        cwd_path.mkdir(parents=True, exist_ok=True)
        fname = name or f"transcript_{counter['n']}.jsonl"
        return _write_transcript(tmp_path / fname, calls, str(cwd_path))

    return _make


@pytest.fixture
def suspicious_fixture() -> Path:
    return FIXTURES / "claude_code_suspicious.jsonl"


@pytest.fixture
def clean_fixture() -> Path:
    return FIXTURES / "claude_code_clean.jsonl"
