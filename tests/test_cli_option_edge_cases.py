from __future__ import annotations

import json
from pathlib import Path

from agent_soc.cli import EXIT_ERROR, EXIT_FINDINGS, EXIT_OK, main


def test_scan_latest_missing_source_still_scans_explicit_paths(clean_fixture: Path, tmp_path: Path, capsys) -> None:
    rc = main(
        [
            "scan",
            str(clean_fixture),
            "--latest",
            "--claude-dir",
            str(tmp_path / "missing"),
            "--format",
            "json",
        ]
    )
    assert rc == EXIT_OK
    out = capsys.readouterr()
    report = json.loads(out.out)
    assert report["summary"]["sessions_scanned"] == 1
    assert "no Claude Code transcripts found" in out.err
    assert any("no Claude Code transcripts found" in w for w in report["warnings"])


def test_scan_latest_missing_source_errors_without_explicit_paths(tmp_path: Path, capsys) -> None:
    rc = main(["scan", "--latest", "--claude-dir", str(tmp_path / "missing")])
    assert rc == EXIT_ERROR
    err = capsys.readouterr().err
    assert "no Claude Code transcripts found" in err
    assert "Try a synthetic audit: agent-soc demo" in err


def test_scan_latest_missing_source_with_paths_still_honors_fail_on(
    suspicious_fixture: Path, tmp_path: Path, capsys
) -> None:
    rc = main(
        [
            "scan",
            str(suspicious_fixture),
            "--latest",
            "--claude-dir",
            str(tmp_path / "missing"),
            "--fail-on",
            "high",
            "--quiet",
        ]
    )
    assert rc == EXIT_FINDINGS
    err = capsys.readouterr().err
    assert "no Claude Code transcripts found" in err


def test_sessions_rejects_non_positive_limit(tmp_path: Path, capsys) -> None:
    assert main(["sessions", "--claude-dir", str(tmp_path), "--limit", "0"]) == EXIT_ERROR
    err = capsys.readouterr().err
    assert "--limit requires a positive count" in err
    assert main(["sessions", "--claude-dir", str(tmp_path), "--limit=-1"]) == EXIT_ERROR
    err = capsys.readouterr().err
    assert "--limit requires a positive count" in err


def test_latest_codex_keeps_supported_path_despite_explicit_alias(tmp_path: Path, capsys) -> None:
    root = tmp_path / "sessions"
    root.mkdir()
    for name in ("one", "two"):
        (root / f"{name}.jsonl").write_text(
            json.dumps({"type": "session_meta", "payload": {"id": name, "cwd": "/repo"}}) + "\n"
        )
    original = root / "one.jsonl"
    alias = tmp_path / "a.txt"
    alias.hardlink_to(original)
    for paths in ([alias, original, alias], [original, alias], [alias]):
        rc = main([
            "scan", *map(str, paths), "--latest", "2", "--source", "codex",
            "--codex-dir", str(root), "--format", "json",
        ])
        output = capsys.readouterr()
        assert json.loads(output.out)["summary"]["sessions_scanned"] == 2
        assert rc == EXIT_OK
