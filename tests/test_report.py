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
    report_to_sarif,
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

def test_report_to_sarif_schema_and_masking(suspicious_fixture: Path) -> None:
    sessions, findings, warnings = analyze([suspicious_fixture])
    report = build_report(sessions, findings, warnings=warnings, generated_at="2026-01-01T00:00:00Z")
    sarif_text = report_to_sarif(report)
    sarif = json.loads(sarif_text)
    assert sarif["$schema"] == "https://json.schemastore.org/sarif-2.1.0.json"
    assert sarif["version"] == "2.1.0"
    assert len(sarif["runs"]) == 1
    run = sarif["runs"][0]
    driver = run["tool"]["driver"]
    assert driver["name"] == report["tool"]["name"]
    assert driver["version"] == report["tool"]["version"]
    assert driver["informationUri"]
    assert run["invocations"][0]["executionSuccessful"] is True
    assert run["invocations"][0]["endTimeUtc"] == report["generated_at"]
    rule_ids = [r["id"] for r in driver["rules"]]
    assert rule_ids == sorted(set(rule_ids), key=rule_ids.index)
    assert len(run["results"]) == len(report["findings"])
    for result, finding in zip(run["results"], report["findings"]):
        assert result["ruleId"] == finding["rule"]
        assert result["ruleId"] in rule_ids
        assert result["level"] in {"error", "warning", "note", "none"}
        assert result["message"]["text"]
        loc = result["locations"][0]["physicalLocation"]
        assert loc["artifactLocation"]["uri"] == finding["evidence"]["transcript"]
        assert loc["region"]["startLine"] == finding["evidence"]["line"]
        assert result["properties"]["findingId"] == finding["id"]
        assert result["properties"]["severity"] == finding["severity"]
    # Masked report means no raw secret-like markers from fixture should leak.
    assert "AKIAIOSFODNN7EXAMPLE" not in sarif_text
    assert "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY" not in sarif_text
    # Deterministic.
    assert report_to_sarif(report) == sarif_text


def test_report_to_sarif_empty_report() -> None:
    report = build_report([], [], generated_at="2026-01-01T00:00:00Z")
    sarif = json.loads(report_to_sarif(report))
    assert sarif["version"] == "2.1.0"
    run = sarif["runs"][0]
    assert run["results"] == []
    assert run["tool"]["driver"]["rules"] == []
    assert run["properties"]["coverage"]["sessions"] == 0


def test_multisession_dedupe_ordering_and_aggregate_counts() -> None:
    from agent_soc.models import Session, ToolCall
    from agent_soc.policy import Policy
    from agent_soc.rules import run_rules

    shared = "/tmp/shared.jsonl"
    s1 = Session(source="claude-code", path=shared, session_id="sess-a", cwd="/repo")
    s1.tool_calls = [
        ToolCall(
            source="claude-code",
            path=shared,
            line=10,
            order=1,
            tool_name="Bash",
            tool_input={"command": "rm -rf /"},
            session_id="sess-a",
            cwd="/repo",
            tool_use_id=None,
            outcome="unknown",
        ),
    ]
    s2 = Session(source="claude-code", path=shared, session_id="sess-b", cwd="/repo")
    s2.tool_calls = [
        ToolCall(
            source="claude-code",
            path=shared,
            line=10,
            order=1,
            tool_name="Bash",
            tool_input={"command": "rm -rf /"},
            session_id="sess-b",
            cwd="/repo",
            tool_use_id=None,
            outcome="unknown",
        ),
        ToolCall(
            source="claude-code",
            path=shared,
            line=20,
            order=2,
            tool_name="Bash",
            tool_input={"command": "git reset --hard"},
            session_id="sess-b",
            cwd="/repo",
            tool_use_id="t2",
            outcome="unknown",
        ),
    ]

    sessions = [s1, s2]
    findings = run_rules(sessions, Policy())
    report = build_report(sessions, findings)

    # Same-path/same-line hit in different sessions must not be collapsed.
    assert len(findings) == 3
    assert report["summary"]["findings"] == 3
    assert report["summary"]["sessions_scanned"] == 2
    assert report["summary"]["tool_calls_analyzed"] == 3
    assert report["summary"]["by_severity"]["critical"] == 2
    assert report["summary"]["by_severity"]["medium"] == 1
    assert report["summary"]["by_severity"]["high"] == 0
    assert sum(report["summary"]["by_severity"].values()) == report["summary"]["findings"]
    assert report["summary"]["rules_triggered"] == ["DESTRUCTIVE_RM", "GIT_HISTORY_REWRITE"]

    # Severity-first ordering, then deterministic session/path/line tie-breaks.
    assert [f["severity"] for f in report["findings"]] == ["critical", "critical", "medium"]
    assert [
        (f["evidence"]["session_id"], f["evidence"]["line"], f["rule"])
        for f in report["findings"]
    ] == [
        ("sess-a", 10, "DESTRUCTIVE_RM"),
        ("sess-b", 10, "DESTRUCTIVE_RM"),
        ("sess-b", 20, "GIT_HISTORY_REWRITE"),
    ]
    assert [f["id"] for f in report["findings"]] == ["ASOC-0001", "ASOC-0002", "ASOC-0003"]


def test_build_report_dedupes_overlapping_hits_for_counts() -> None:
    from agent_soc.models import Evidence, Finding

    finding = Finding(
        rule="DESTRUCTIVE_RM",
        severity=Severity.CRITICAL,
        category="destructive-command",
        title="Recursive forced deletion",
        description="d",
        evidence=Evidence(
            path="/tmp/a.jsonl",
            line=1,
            location="command",
            tool="Bash",
            session_id="s1",
            excerpt="rm -rf /",
            matched="root_or_system_target",
        ),
        remediation="r",
        confidence="high",
    )
    duplicate = Finding(
        rule=finding.rule,
        severity=finding.severity,
        category=finding.category,
        title=finding.title,
        description=finding.description,
        evidence=Evidence(
            path="/tmp/a.jsonl",
            line=1,
            location="command",
            tool="Bash",
            session_id="s1",
            excerpt="rm -rf /",
            matched="root_or_system_target",
        ),
        remediation=finding.remediation,
        confidence=finding.confidence,
    )

    report = build_report([], [finding, duplicate], generated_at="2026-01-01T00:00:00Z")
    assert report["summary"]["findings"] == 1
    assert report["summary"]["by_severity"]["critical"] == 1
    assert sum(report["summary"]["by_severity"].values()) == 1
    assert [f["id"] for f in report["findings"]] == ["ASOC-0001"]
