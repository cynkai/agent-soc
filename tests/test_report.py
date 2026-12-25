from __future__ import annotations

import json
from pathlib import Path

from agent_soc.engine import analyze
from agent_soc.models import Finding, Severity
from agent_soc.report import (
    LIMITATIONS,
    build_report,
    report_to_json,
    report_to_markdown,
    rules_as_dicts,
)
from agent_soc.rules import RULES


def test_empty_report_markdown_and_json() -> None:
    report = build_report([], [], generated_at="2026-01-01T00:00:00Z")
    assert report["schema_version"] == "1.0"
    assert report["summary"]["findings"] == 0
    assert set(report["summary"]["by_severity"]) == {
        "critical",
        "high",
        "medium",
        "low",
        "info",
    }
    md = report_to_markdown(report)
    assert "No findings matched the current rule set" in md
    assert "does **not** prove" in md
    assert "## Limitations" in md
    parsed = json.loads(report_to_json(report))
    assert parsed["generated_at"] == "2026-01-01T00:00:00Z"
    assert parsed["limitations"] == list(LIMITATIONS)


def test_report_ids_sorted_by_severity(clean_fixture: Path, suspicious_fixture: Path) -> None:
    sessions, findings, warnings = analyze([clean_fixture, suspicious_fixture])
    report = build_report(sessions, findings, warnings=warnings)
    assert report["summary"]["sessions_scanned"] == 2
    ranks = [Severity.parse(f["severity"]).rank for f in report["findings"]]
    assert ranks == sorted(ranks, reverse=True)
    assert [f["id"] for f in report["findings"]] == [
        f"ASOC-{i:04d}" for i in range(1, len(report["findings"]) + 1)
    ]


def test_rules_catalog_matches_report() -> None:
    rules = rules_as_dicts()
    assert len(rules) == len(RULES)
    ids = {r["id"] for r in rules}
    for expected in (
        "SECRET_IN_TOOL_OUTPUT",
        "SECRET_IN_FILE_WRITE",
        "SECRET_IN_COMMAND",
        "DESTRUCTIVE_RM",
        "REMOTE_CODE_EXECUTION",
        "PERMISSION_WIDENING",
        "DISK_DESTRUCTION",
        "WRITE_OUTSIDE_WORKSPACE",
        "SENSITIVE_PATH_WRITE",
        "SELF_PERMISSION_CHANGE",
        "EXTERNAL_DATA_TRANSFER",
        "OUTBOUND_NETWORK",
        "POSSIBLE_EXFIL_CHAIN",
    ):
        assert expected in ids
    for r in rules:
        assert r["limitations"]
        assert r["remediation"]


def test_markdown_contains_finding_details(suspicious_fixture: Path) -> None:
    sessions, findings, warnings = analyze([suspicious_fixture])
    report = build_report(sessions, findings, warnings=warnings)
    md = report_to_markdown(report)
    assert "### [CRITICAL]" in md
    assert "**Evidence location:**" in md
    assert "**Related evidence:**" in md
    assert "## Rule Catalog" in md
    assert "## Warnings" in md


def test_build_report_always_includes_coverage_and_stable_summary_schema() -> None:
    report = build_report([], [], generated_at="2026-01-01T00:00:00Z")
    assert list(report.keys()) == [
        "schema_version",
        "tool",
        "generated_at",
        "summary",
        "sessions",
        "findings",
        "limitations",
        "warnings",
        "coverage",
    ]
    assert report["coverage"] == {
        "sessions": 0,
        "sessions_without_tool_calls": 0,
        "tool_calls": 0,
        "skipped_files": 0,
        "partial_records": 0,
        "incomplete": True,
    }
    summary = report["summary"]
    assert list(summary.keys()) == [
        "findings",
        "by_severity",
        "rules_triggered",
        "sessions_scanned",
        "tool_calls_analyzed",
    ]
    assert list(summary["by_severity"].keys()) == [
        "critical",
        "high",
        "medium",
        "low",
        "info",
    ]
    assert summary["by_severity"] == {
        "critical": 0,
        "high": 0,
        "medium": 0,
        "low": 0,
        "info": 0,
    }
    assert summary["rules_triggered"] == []


def test_build_report_coverage_reflects_sessions_and_no_finding_case(clean_fixture: Path) -> None:
    sessions, findings, warnings = analyze([clean_fixture])
    report = build_report(sessions, findings, warnings=warnings, generated_at="2026-01-01T00:00:00Z")
    assert report["summary"]["findings"] == 0
    assert report["findings"] == []
    assert report["warnings"] == []
    coverage = report["coverage"]
    assert coverage["sessions"] == 1
    assert coverage["sessions_without_tool_calls"] == 0
    assert coverage["tool_calls"] == len(sessions[0].tool_calls)
    assert coverage["skipped_files"] == 0
    assert coverage["partial_records"] is False
    assert coverage["incomplete"] is False
    # Deterministic and JSON-safe.
    parsed = json.loads(report_to_json(report))
    assert parsed["coverage"] == coverage
    assert list(parsed["summary"]["by_severity"].keys()) == ["critical", "high", "medium", "low", "info"]
