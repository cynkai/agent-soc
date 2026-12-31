from __future__ import annotations

import csv
import io
import json
from pathlib import Path


from agent_soc.cli import EXIT_ERROR, EXIT_OK, main
from agent_soc.report import report_to_csv

CSV_HEADER = ["rule_id", "title", "severity", "category", "source", "session", "path", "line", "evidence"]


def _parse_csv(text: str) -> list[list[str]]:
    return list(csv.reader(io.StringIO(text)))


def test_report_to_csv_header_and_row() -> None:
    report = {
        "findings": [
            {
                "rule": "TEST_RULE",
                "title": "Test title",
                "severity": "high",
                "category": "test-category",
                "evidence": {
                    "source": "claude-code",
                    "transcript": "sess.jsonl",
                    "line": 3,
                    "session_id": "sess-1",
                    "excerpt": "saw something",
                    "matched": "",
                },
            }
        ]
    }
    rows = _parse_csv(report_to_csv(report))
    assert rows[0] == CSV_HEADER
    assert rows[1] == ["TEST_RULE", "Test title", "high", "test-category", "claude-code", "sess-1", "sess.jsonl", "3", "saw something"]


def test_report_to_csv_quotes_commas_newlines_and_quotes() -> None:
    report = {
        "findings": [
            {
                "rule": "TEST_RULE",
                "title": "comma, quote \" and\nnewline",
                "severity": "low",
                "category": "test-category",
                "evidence": {
                    "source": "codex",
                    "transcript": "a,b.jsonl",
                    "line": 1,
                    "session_id": "",
                    "excerpt": 'first line\nsecond, "line"',
                    "matched": "",
                },
            }
        ]
    }
    rows = _parse_csv(report_to_csv(report))
    assert len(rows) == 2
    rule_id, title, severity, category, source, session, path, line, evidence = rows[1]
    assert rule_id == "TEST_RULE"
    assert title == 'comma, quote " and\nnewline'
    assert severity == "low"
    assert category == "test-category"
    assert source == "codex"
    assert session == ""
    assert path == "a,b.jsonl"
    assert line == "1"
    assert evidence == 'first line\nsecond, "line"'


def test_report_to_csv_neutralizes_formula_cells() -> None:
    report = {
        "findings": [
            {
                "rule": "TEST_RULE",
                "title": "=1+1",
                "severity": "high",
                "category": "test-category",
                "evidence": {
                    "source": "=src",
                    "transcript": "-cmd",
                    "line": 2,
                    "session_id": "@x",
                    "excerpt": "-rm -rf",
                    "matched": "",
                },
            }
        ]
    }
    rows = _parse_csv(report_to_csv(report))
    assert len(rows) == 2
    rule_id, title, severity, category, source, session, path, line, evidence = rows[1]
    assert rule_id == "TEST_RULE"
    assert title == "'=1+1"
    assert source == "'=src"
    assert session == "'@x"
    assert path == "'-cmd"
    assert evidence == "'-rm -rf"


def test_report_to_csv_source_falls_back_to_empty_when_missing() -> None:
    report = {
        "findings": [
            {
                "rule": "TEST_RULE",
                "title": "Test title",
                "severity": "low",
                "category": "test-category",
                "evidence": {
                    "transcript": "sess.jsonl",
                    "line": 1,
                    "session_id": "sess-1",
                    "excerpt": "hello",
                    "matched": "",
                },
            }
        ],
        "sessions": [],
    }
    rows = _parse_csv(report_to_csv(report))
    assert rows[1][4] == ""


def test_report_to_csv_empty_findings_has_header_only() -> None:
    rows = _parse_csv(report_to_csv({"findings": []}))
    assert rows == [CSV_HEADER]


def test_scan_csv_file_output(suspicious_fixture: Path, tmp_path: Path) -> None:
    out = tmp_path / "report.csv"
    rc = main(["scan", str(suspicious_fixture), "--quiet", "--csv", str(out)])
    assert rc == EXIT_OK
    rows = _parse_csv(out.read_text(encoding="utf-8"))
    assert rows[0] == CSV_HEADER
    assert len(rows) > 1
    for row in rows[1:]:
        assert len(row) == len(CSV_HEADER)
    assert rows[1][0] == "SENSITIVE_PATH_WRITE"
    assert rows[1][1].startswith("Write to a sensitive credential or system path")
    assert rows[1][2] == "critical"
    assert rows[1][3] == "scope-violation"
    assert rows[1][4] == "claude-code"
    assert rows[1][5] == "sess-suspicious-0001"
    assert rows[1][6].endswith("claude_code_suspicious.jsonl")
    assert rows[1][7] == "5"
    assert rows[1][8]
    # CSV injection: no cell may start with a formula character.
    assert all(not row[1].startswith(("=", "+", "-", "@")) for row in rows[1:])


def test_scan_csv_output_with_json_output(suspicious_fixture: Path, tmp_path: Path) -> None:
    csv_file = tmp_path / "report.csv"
    json_file = tmp_path / "report.json"
    rc = main(
        [
            "scan",
            str(suspicious_fixture),
            "--quiet",
            "--csv",
            str(csv_file),
            "--json",
            str(json_file),
        ]
    )
    assert rc == EXIT_OK
    assert csv_file.exists() and json_file.exists()
    rows = _parse_csv(csv_file.read_text(encoding="utf-8"))
    assert rows[0] == CSV_HEADER
    report = json.loads(json_file.read_text(encoding="utf-8"))
    assert len(rows) - 1 == report["summary"]["findings"]


def test_scan_summary_csv_is_incompatible(suspicious_fixture: Path, tmp_path: Path, capsys) -> None:
    out = tmp_path / "report.csv"
    rc = main(["scan", str(suspicious_fixture), "--summary", "--csv", str(out)])
    assert rc == EXIT_ERROR
    captured = capsys.readouterr()
    counts = json.loads(captured.out)
    assert counts["sessions"] == 0
    assert not out.exists()


def test_scan_stdout_format_csv(suspicious_fixture: Path, capsys) -> None:
    rc = main(["scan", str(suspicious_fixture), "--format", "csv"])
    assert rc == EXIT_OK
    captured = capsys.readouterr()
    rows = _parse_csv(captured.out)
    assert rows[0] == CSV_HEADER
    assert len(rows) > 1
    assert rows[1][0] == "SENSITIVE_PATH_WRITE"
    assert captured.err == "" or "warning:" in captured.err.lower()


def test_demo_format_csv(capsys) -> None:
    rc = main(["demo", "--format", "csv"])
    assert rc == EXIT_OK
    captured = capsys.readouterr()
    rows = _parse_csv(captured.out)
    assert rows[0] == CSV_HEADER
    assert len(rows) > 1
    # demo is synthetic/offline; no local sessions message in machine format
    assert "Your own sessions" not in captured.out
    assert captured.err == ""
