from __future__ import annotations

import json
import shutil
from pathlib import Path

import pytest

from agent_soc import __version__
from agent_soc.cli import EXIT_ERROR, EXIT_FINDINGS, EXIT_OK, build_parser, main


def test_version_and_help(capsys) -> None:
    with pytest.raises(SystemExit) as excinfo:
        main(["--version"])
    assert excinfo.value.code == 0
    assert __version__ in capsys.readouterr().out
    with pytest.raises(SystemExit) as excinfo:
        main(["--help"])
    assert excinfo.value.code == 0
    out = capsys.readouterr().out
    assert "scan" in out and "sessions" in out and "mcp" in out
    assert main([]) == EXIT_OK


def test_parser_has_expected_subcommands() -> None:
    parser = build_parser()
    args = parser.parse_args(["scan", "a.jsonl", "--format", "json", "--fail-on", "high"])
    assert args.command == "scan" and args.fail_on == "high"
    args = parser.parse_args(["scan", "--latest"])
    assert args.latest == 1


def test_scan_markdown_default(suspicious_fixture: Path, capsys) -> None:
    rc = main(["scan", str(suspicious_fixture)])
    assert rc == EXIT_OK
    out = capsys.readouterr().out
    assert out.startswith("# agent-soc session audit report")
    assert "DESTRUCTIVE_RM" in out
    assert "sk-proj-AbCdEf1234567890XyZ9876543210" not in out
    err = capsys.readouterr().err
    assert err == ""


def test_scan_json_stdout_and_files(suspicious_fixture: Path, tmp_path: Path, capsys) -> None:
    json_out = tmp_path / "out" / "report.json"
    md_out = tmp_path / "out" / "report.md"
    rc = main(
        [
            "scan",
            str(suspicious_fixture),
            "--format",
            "json",
            "--json",
            str(json_out),
            "--md",
            str(md_out),
        ]
    )
    assert rc == EXIT_OK
    stdout = capsys.readouterr().out
    parsed = json.loads(stdout)
    assert parsed["summary"]["findings"] > 0
    assert json.loads(json_out.read_text())["summary"] == parsed["summary"]
    assert md_out.read_text().startswith("# agent-soc session audit report")


def test_fail_on_thresholds(suspicious_fixture: Path, clean_fixture: Path, capsys) -> None:
    assert main(["scan", str(clean_fixture), "--fail-on", "critical", "--quiet"]) == EXIT_OK
    assert main(["scan", str(clean_fixture), "--fail-on", "low", "--quiet"]) == EXIT_OK
    assert main(["scan", str(suspicious_fixture), "--fail-on", "high", "--quiet"]) == EXIT_FINDINGS
    assert main(["scan", str(suspicious_fixture), "--fail-on", "critical", "--quiet"]) == EXIT_FINDINGS
    assert main(["scan", str(suspicious_fixture), "--fail-on", "none", "--quiet"]) == EXIT_OK
    capsys.readouterr()


def test_scan_min_severity(suspicious_fixture: Path, capsys) -> None:
    rc = main(["scan", str(suspicious_fixture), "--format", "json", "--min-severity", "critical"])
    assert rc == EXIT_OK
    report = json.loads(capsys.readouterr().out)
    assert all(f["severity"] == "critical" for f in report["findings"])
    assert report["findings"]


def test_scan_latest_and_directory(suspicious_fixture: Path, clean_fixture: Path, tmp_path: Path, capsys) -> None:
    shutil.copy(clean_fixture, tmp_path / "a.jsonl")
    shutil.copy(suspicious_fixture, tmp_path / "b.jsonl")
    import os

    os.utime(tmp_path / "a.jsonl", (1_700_000_000, 1_700_000_000))
    os.utime(tmp_path / "b.jsonl", (1_700_000_100, 1_700_000_100))

    rc = main(["scan", "--latest", "--claude-dir", str(tmp_path), "--format", "json"])
    assert rc == EXIT_OK
    report = json.loads(capsys.readouterr().out)
    assert report["summary"]["sessions_scanned"] == 1
    assert report["findings"]
    assert "b.jsonl" in report["sessions"][0]["transcript"]

    rc = main(["scan", str(tmp_path), "--format", "json"])
    assert rc == EXIT_OK
    report = json.loads(capsys.readouterr().out)
    assert report["summary"]["sessions_scanned"] == 2


def test_scan_errors(tmp_path: Path, capsys) -> None:
    assert main(["scan", "--quiet"]) == EXIT_ERROR
    assert main(["scan", str(tmp_path / "nope.jsonl")]) == EXIT_ERROR
    (tmp_path / "empty.jsonl").write_text("", encoding="utf-8")
    assert main(["scan", str(tmp_path / "empty.jsonl")]) == EXIT_ERROR
    assert main(["scan", "--latest", "--claude-dir", str(tmp_path / "none")]) == EXIT_ERROR
    capsys.readouterr()


def test_scan_config_autodiscovery_and_override(
    suspicious_fixture: Path, tmp_path: Path, monkeypatch, capsys
) -> None:
    (tmp_path / ".agent-soc.toml").write_text(
        'disable_rules = ["DESTRUCTIVE_RM"]\nmin_severity = "low"\n\n[severity_overrides]\nGIT_HISTORY_REWRITE = "critical"\n',
        encoding="utf-8",
    )
    monkeypatch.chdir(tmp_path)
    rc = main(["scan", str(suspicious_fixture), "--format", "json"])
    assert rc == EXIT_OK
    report = json.loads(capsys.readouterr().out)
    rules = {f["rule"] for f in report["findings"]}
    assert "DESTRUCTIVE_RM" not in rules
    git = [f for f in report["findings"] if f["rule"] == "GIT_HISTORY_REWRITE"]
    assert git and git[0]["severity"] == "critical"

    rc = main(["scan", str(suspicious_fixture), "--format", "json", "--no-config"])
    report = json.loads(capsys.readouterr().out)
    assert "DESTRUCTIVE_RM" in {f["rule"] for f in report["findings"]}

    (tmp_path / "bad.toml").write_text("unknown_key = 1\n", encoding="utf-8")
    assert main(["scan", str(suspicious_fixture), "--config", str(tmp_path / "bad.toml"), "--quiet"]) == EXIT_ERROR
    capsys.readouterr()


def test_rules_command(capsys) -> None:
    assert main(["rules"]) == EXIT_OK
    out = capsys.readouterr().out
    assert "SECRET_IN_TOOL_OUTPUT" in out and "limitation:" in out
    assert main(["rules", "--json"]) == EXIT_OK
    rules = json.loads(capsys.readouterr().out)
    assert isinstance(rules, list) and all("id" in r for r in rules)


def test_sessions_command(clean_fixture: Path, tmp_path: Path, capsys) -> None:
    shutil.copy(clean_fixture, tmp_path / "one.jsonl")
    assert main(["sessions", "--claude-dir", str(tmp_path)]) == EXIT_OK
    out = capsys.readouterr().out
    assert "one.jsonl" in out
    assert main(["sessions", "--claude-dir", str(tmp_path), "--json", "--limit", "5"]) == EXIT_OK
    data = json.loads(capsys.readouterr().out)
    assert len(data["sessions"]) == 1
    assert data["sessions"][0]["source"] == "claude-code"
    assert main(["sessions", "--claude-dir", str(tmp_path / "empty")]) == EXIT_OK
    assert "No Claude Code transcripts" in capsys.readouterr().out
