from __future__ import annotations

import json
from pathlib import Path
from urllib.parse import unquote

from agent_soc.engine import analyze
from agent_soc.key_formats import REVOCATION_URLS
from agent_soc.models import Severity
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
    formats_limitation = next(l for l in parsed["limitations"] if l.startswith("Supports "))
    for source in ("Claude Code JSONL", "Codex JSONL/JSONL.zst", "Gemini CLI JSON session files", "Copilot CLI JSONL event logs", "Cline/Roo Code JSON task transcripts", "OpenCode SQLite"):
        assert source in formats_limitation, source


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
        "by_category",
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
        assert unquote(loc["artifactLocation"]["uri"]) == finding["evidence"]["transcript"]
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


def test_report_to_sarif_spec_audit_synthetic() -> None:
    """Synthetic SARIF audit: schema, required fields, rule refs, levels, fingerprints, ordering."""
    from agent_soc.models import Evidence, Finding, Session, Severity, ToolCall

    sessions = [
        Session(
            source="claude-code",
            path="/tmp/project-a/.claude/sess-a.jsonl",
            session_id="sess-a",
            cwd="/tmp/project-a",
            started_at="2026-01-01T00:00:00Z",
            ended_at="2026-01-01T00:01:00Z",
            event_count=3,
            tool_calls=[
                ToolCall(source="claude-code", path="/tmp/project-a/.claude/sess-a.jsonl", line=1, order=1,
                         tool_name="Bash", tool_input={"command": "echo hi"}, session_id="sess-a")
            ],
        ),
        Session(
            source="codex",
            path="/tmp/project b/ünicode session#1?%20.jsonl",
            session_id="sess-b",
            cwd="/tmp/project b",
            started_at="2026-01-01T00:02:00Z",
            ended_at="2026-01-01T00:03:00Z",
            event_count=2,
            tool_calls=[
                ToolCall(source="codex", path="/tmp/project b/ünicode session#1?%20.jsonl", line=2, order=1,
                         tool_name="shell_command", tool_input={"command": "curl example.com"}, session_id="sess-b")
            ],
        ),
    ]
    # Synthetic findings across severities/rules/sessions/locations/special chars/masked values.
    findings = [
        Finding(
            rule="REMOTE_CODE_EXECUTION",
            severity=Severity.CRITICAL,
            category="destructive-command",
            title="Dangerous command",
            description="desc",
            evidence=Evidence(
                path="/tmp/project-a/.claude/sess-a.jsonl",
                line=10,
                location="tool_input.command",
                tool="Bash",
                session_id="sess-a",
                tool_use_id="toolu_1",
                timestamp="2026-01-01T00:00:01Z",
                excerpt="rm -rf /tmp/\u2603 \"quoted\" `tick`",
                matched="rm -rf /",
            ),
            remediation="don't",
        ),
        Finding(
            rule="SECRET_IN_COMMAND",
            severity=Severity.HIGH,
            category="secret-exposure",
            title="Secret in command",
            description="desc",
            evidence=Evidence(
                path="/tmp/project b/ünicode session#1?%20.jsonl",
                line=20,
                location="tool_input.command",
                tool="shell_command",
                session_id="sess-b",
                tool_use_id="toolu_2",
                timestamp="2026-01-01T00:02:01Z",
                excerpt="curl -H 'Authorization: Bearer AKIAIOSFODNN7EXAMPLE'",
                matched="AWS_ACCESS_KEY_ID=AKIA...",
            ),
            related=[
                Evidence(
                    path="/tmp/project b/ünicode session#1?%20.jsonl",
                    line=21,
                    location="tool_result",
                    tool="shell_command",
                    session_id="sess-b",
                    excerpt="token=sk-abc123SECRET",
                    matched="sk-...",
                )
            ],
            remediation="mask",
        ),
        Finding(
            rule="WRITE_OUTSIDE_WORKSPACE",
            severity=Severity.MEDIUM,
            category="scope-violation",
            title="Outside workspace",
            description="desc",
            evidence=Evidence(
                path="/tmp/project-a/.claude/sess-a.jsonl",
                line=30,
                location="tool_input.command",
                tool="Bash",
                session_id="sess-a",
                excerpt="curl https://alice:supersecret@example.com/\u00e9?q=<x>",
                matched="https://alice:supersecret@example.com",
            ),
        ),
        Finding(
            rule="SUDO_EXECUTION",
            severity=Severity.LOW,
            category="privilege-escalation",
            title="Sudo",
            description="desc",
            evidence=Evidence(
                path="/tmp/project-a/.claude/sess-a.jsonl",
                line=40,
                location="tool_input.command",
                tool="Bash",
                session_id="sess-a",
                excerpt="chmod 777 file.txt",
                matched="chmod 777",
            ),
        ),
        Finding(
            rule="OUTBOUND_NETWORK",
            severity=Severity.INFO,
            category="network-exfiltration",
            title="Outbound",
            description="desc",
            evidence=Evidence(
                path="/tmp/project b/ünicode session#1?%20.jsonl",
                line=50,
                location="tool_input.command",
                tool="shell_command",
                session_id="sess-b",
                excerpt="echo $(whoami) > /tmp/out\nsecond line",
                matched="curl",
            ),
        ),
    ]

    report = build_report(sessions, findings, generated_at="2026-01-02T03:04:05Z")
    # Baseline fingerprint suppression consistency input
    from agent_soc.baseline import apply_baseline, build_baseline, finding_fingerprint
    baseline = build_baseline(findings)
    baseline_fps = {e["fingerprint"] for e in baseline["fingerprints"]}
    active, suppressed = apply_baseline(findings, baseline_fps)
    assert len(active) == 0
    assert len(suppressed) == len(findings)
    # Fingerprints stable
    fps1 = [finding_fingerprint(f) for f in findings]
    fps2 = [finding_fingerprint(f) for f in findings]
    assert fps1 == fps2

    sarif_text = report_to_sarif(report)
    sarif = json.loads(sarif_text)
    assert sarif["$schema"] == "https://json.schemastore.org/sarif-2.1.0.json"
    assert sarif["version"] == "2.1.0"
    assert len(sarif["runs"]) == 1
    run = sarif["runs"][0]
    driver = run["tool"]["driver"]
    assert driver["name"] == report["tool"]["name"] == "agent-soc"
    assert driver["version"] == report["tool"]["version"]
    assert driver["informationUri"] == "https://github.com/cynkai/agent-soc"
    assert run["invocations"] == [{"executionSuccessful": True, "endTimeUtc": "2026-01-02T03:04:05Z"}]

    # Rules: unique, first-seen in finding order, valid references.
    rule_ids = [r["id"] for r in driver["rules"]]
    assert rule_ids == list(dict.fromkeys(f["rule"] for f in report["findings"]))
    for i, rule in enumerate(driver["rules"]):
        assert rule["id"]
        assert rule["name"] == rule["id"]
        assert rule["shortDescription"]["text"]
        assert rule["fullDescription"]["text"]
        assert rule["help"]["text"]
        assert rule["defaultConfiguration"]["level"] in {"error", "warning", "note", "none"}
        assert rule["properties"]["security-severity"]
        assert "security" in rule["properties"]["tags"]

    # Results: required fields, rule references, mapping, ordering, locations, fingerprints.
    assert len(run["results"]) == len(report["findings"])
    level_by_sev = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "none"}
    for result, finding in zip(run["results"], report["findings"], strict=True):
        assert result["ruleId"] == finding["rule"]
        assert result["ruleIndex"] == rule_ids.index(finding["rule"])
        assert 0 <= result["ruleIndex"] < len(rule_ids)
        assert result["level"] == level_by_sev[finding["severity"]]
        assert result["message"]["text"]
        uri = result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
        assert unquote(uri) == finding["evidence"]["transcript"]
        assert uri.isascii() and not any(char in uri for char in " #?")
        assert result["locations"][0]["physicalLocation"]["region"]["startLine"] == finding["evidence"]["line"]
        assert result["properties"]["findingId"] == finding["id"]
        assert result["properties"]["fingerprint"] == finding["fingerprint"]
        assert result["partialFingerprints"]["agentSoc/v1"] == finding["fingerprint"]
        assert result["properties"]["severity"] == finding["severity"]
        assert result["properties"]["category"] == finding["category"]
        assert result["properties"]["confidence"] == finding["confidence"]

    # Related location preserved.
    rel_result = next(r for r in run["results"] if r["ruleId"] == "SECRET_IN_COMMAND")
    assert "%C3%BCnicode%20session%231%3F%2520.jsonl" in rel_result["relatedLocations"][0]["physicalLocation"]["artifactLocation"]["uri"]
    assert rel_result["relatedLocations"][0]["physicalLocation"]["region"]["startLine"] == 21

    # Consistency with JSON output.
    json_report = json.loads(report_to_json(report))
    assert [r["ruleId"] for r in run["results"]] == [f["rule"] for f in json_report["findings"]]
    assert [r["properties"]["findingId"] for r in run["results"]] == [f["id"] for f in json_report["findings"]]
    assert [r["properties"]["fingerprint"] for r in run["results"]] == [f["fingerprint"] for f in json_report["findings"]]
    assert [unquote(r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]) for r in run["results"]] == \
        [f["evidence"]["transcript"] for f in json_report["findings"]]

    # Deterministic and masked.
    assert report_to_sarif(report) == sarif_text
    assert "AKIAIOSFODNN7EXAMPLE" not in sarif_text
    assert "supersecret@example.com" not in sarif_text
    assert "sk-abc123SECRET" not in sarif_text

    # Coverage/warnings surfaced.
    assert run["properties"]["coverage"]["sessions"] == 2
    assert isinstance(run["properties"]["warnings"], list)


def test_report_to_sarif_no_findings_consistency() -> None:
    from agent_soc.models import Session, ToolCall

    session = Session(
        source="claude-code",
        path="/tmp/clean.jsonl",
        session_id="s1",
        cwd="/tmp",
        started_at="2026-01-01T00:00:00Z",
        ended_at="2026-01-01T00:00:01Z",
        event_count=1,
        tool_calls=[
            ToolCall(source="claude-code", path="/tmp/clean.jsonl", line=1, order=1,
                     tool_name="Read", tool_input={"file_path": "README.md"}, session_id="s1")
        ],
    )
    report = build_report([session], [], generated_at="2026-01-01T00:00:00Z")
    sarif_text = report_to_sarif(report)
    sarif = json.loads(sarif_text)
    run = sarif["runs"][0]
    assert sarif["version"] == "2.1.0"
    assert run["tool"]["driver"]["informationUri"] == "https://github.com/cynkai/agent-soc"
    assert run["results"] == []
    assert run["tool"]["driver"]["rules"] == []
    assert run["invocations"][0]["executionSuccessful"] is True
    assert run["properties"]["coverage"]["sessions"] == 1
    assert run["properties"]["coverage"]["tool_calls"] == 1
    # Consistent with JSON.
    json_report = json.loads(report_to_json(report))
    assert json_report["summary"]["findings"] == 0
    assert json_report["findings"] == []
    assert report_to_sarif(report) == sarif_text


def test_remediation_guidance_is_rule_specific_and_surfaces_in_outputs(suspicious_fixture: Path) -> None:
    sessions, findings, warnings = analyze([suspicious_fixture])
    report = build_report(sessions, findings, warnings=warnings, generated_at="2026-01-01T00:00:00Z")
    rule_remediation = {r.id: r.remediation for r in RULES}

    # Every rule has deterministic static remediation guidance.
    assert len(rule_remediation) == len(RULES)
    for rule in RULES:
        assert rule.remediation == rule_remediation[rule.id]
        assert isinstance(rule.remediation, str)
        assert rule.remediation.strip()
        assert len(rule.remediation) <= 240
        assert "\n" not in rule.remediation

    # JSON findings carry additive rule-specific remediation guidance.
    for finding in report["findings"]:
        assert "remediation" in finding
        assert finding["remediation"].strip()
        static = rule_remediation[finding["rule"]]
        matched = finding["evidence"].get("matched") or ""
        if finding["rule"].startswith("SECRET_IN_") and matched in REVOCATION_URLS:
            # Known key findings add the service and the revocation page.
            assert REVOCATION_URLS[matched] in finding["remediation"]
            assert REVOCATION_URLS[matched] in finding["description"]
            assert len(finding["description"]) > 0
        else:
            # Guidance is deterministic: either the static rule guidance or a known
            # rule-specific deterministic override.
            assert finding["remediation"] in {static, "Verify which paths, if any, were deleted and check backups."}

    md = report_to_markdown(report)
    for finding in report["findings"]:
        assert f"**Remediation:** {_md_line_for_test(finding['remediation'])}" in md

    sarif = json.loads(report_to_sarif(report))
    run = sarif["runs"][0]
    rules_by_id = {r["id"]: r for r in run["tool"]["driver"]["rules"]}
    for rule_id, rule in rules_by_id.items():
        assert rule_remediation[rule_id] in rule["help"]["text"]
        assert "Limitation:" in rule["help"]["text"]

    for result, finding in zip(run["results"], report["findings"], strict=True):
        assert result["properties"]["remediation"] == finding["remediation"]
        assert f"Remediation: {finding['remediation']}" in result["message"]["text"]

    # list_rules / catalog exposure is backward-compatible and includes guidance.
    catalog = {r["id"]: r for r in rules_as_dicts()}
    assert set(catalog) == set(rule_remediation)
    for rule_id, entry in catalog.items():
        assert entry["remediation"] == rule_remediation[rule_id]


def _md_line_for_test(text: str) -> str:
    from agent_soc.report import _md_line
    return _md_line(text)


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


def test_markdown_findings_by_rule_table_zero_findings() -> None:
    report = build_report([], [], generated_at="2026-01-01T00:00:00Z")
    md = report_to_markdown(report)
    assert "Findings by rule" not in md


def test_markdown_findings_by_rule_table_one_finding() -> None:
    from agent_soc.models import Evidence, Finding, Severity

    finding = Finding(
        rule="SECRET_IN_COMMAND",
        severity=Severity.HIGH,
        category="secret-exposure",
        title="Secret in command",
        description="desc",
        evidence=Evidence(
            path="/tmp/sess.jsonl",
            line=7,
            location="tool_input.command",
            tool="Bash",
            session_id="s1",
        ),
        remediation="fix",
    )
    report = build_report([], [finding], generated_at="2026-01-01T00:00:00Z")
    md = report_to_markdown(report)

    assert "### Findings by rule" in md
    header = "| Severity | Rule | Title | Count | First evidence |"
    assert header in md
    assert "| --- | --- | --- | --- | --- |" in md
    assert (
        "| high | `SECRET_IN_COMMAND` | Secret in command | 1 | `/tmp/sess.jsonl:7` |"
        in md
    )

    # Sum of counts equals summary findings.
    lines = md.splitlines()
    start = lines.index(header)
    rows = []
    for line in lines[start + 2 :]:
        if not line.startswith("|"):
            break
        rows.append(line)
    assert len(rows) == 1
    assert (
        sum(int(r.split("|")[4].strip()) for r in rows)
        == report["summary"]["findings"]
        == 1
    )


def test_markdown_findings_by_rule_table_groups_sorts_and_ties() -> None:
    from agent_soc.models import Evidence, Finding, Severity

    findings = [
        # Same rule, mixed severities, multiple transcripts.
        Finding(
            rule="SECRET_IN_COMMAND",
            severity=Severity.HIGH,
            category="secret-exposure",
            title="Secret in command",
            description="d",
            evidence=Evidence(
                path="/tmp/b.jsonl", line=20, location="tool_input.command"
            ),
        ),
        Finding(
            rule="SECRET_IN_COMMAND",
            severity=Severity.CRITICAL,
            category="secret-exposure",
            title="Secret in command",
            description="d",
            evidence=Evidence(
                path="/tmp/a.jsonl", line=5, location="tool_input.command"
            ),
        ),
        Finding(
            rule="SECRET_IN_COMMAND",
            severity=Severity.HIGH,
            category="secret-exposure",
            title="Secret in command",
            description="d",
            evidence=Evidence(
                path="/tmp/a.jsonl", line=2, location="tool_input.command"
            ),
        ),
        # Tie case: same severity+count as another rule below.
        Finding(
            rule="REMOTE_CODE_EXECUTION",
            severity=Severity.HIGH,
            category="destructive-command",
            title="Dangerous command",
            description="d",
            evidence=Evidence(
                path="/tmp/c.jsonl", line=1, location="tool_input.command"
            ),
        ),
        Finding(
            rule="DISK_DESTRUCTION",
            severity=Severity.HIGH,
            category="destructive-command",
            title="Disk destruction",
            description="d",
            evidence=Evidence(
                path="/tmp/d.jsonl", line=9, location="tool_input.command"
            ),
        ),
    ]
    report = build_report([], findings, generated_at="2026-01-01T00:00:00Z")
    md = report_to_markdown(report)

    # Table exists and is after severity counts, before Sessions.
    sev_idx = md.index("| info | 0 |")
    table_idx = md.index("### Findings by rule")
    sessions_idx = md.index("## Sessions")
    assert sev_idx < table_idx < sessions_idx

    header = "| Severity | Rule | Title | Count | First evidence |"
    lines = md.splitlines()
    start = lines.index(header)
    assert lines[start + 1] == "| --- | --- | --- | --- | --- |"
    rows = []
    for line in lines[start + 2 :]:
        if not line.startswith("|"):
            break
        rows.append(line)

    # One row per rule+severity. Sorted by severity, then count desc, then rule name.
    # SECRET_IN_COMMAND critical (1) then high (2). Then high ties (count 1): DISK_DESTRUCTION, REMOTE_CODE_EXECUTION.
    assert rows == [
        "| critical | `SECRET_IN_COMMAND` | Secret in command | 1 | `/tmp/a.jsonl:5` |",
        "| high | `SECRET_IN_COMMAND` | Secret in command | 2 | `/tmp/a.jsonl:2` |",
        "| high | `DISK_DESTRUCTION` | Disk destruction | 1 | `/tmp/d.jsonl:9` |",
        "| high | `REMOTE_CODE_EXECUTION` | Dangerous command | 1 | `/tmp/c.jsonl:1` |",
    ]

    assert (
        sum(int(r.split("|")[4].strip()) for r in rows)
        == report["summary"]["findings"]
        == 5
    )


def test_markdown_findings_by_rule_table_escapes_values() -> None:
    from agent_soc.models import Evidence, Finding, Severity
    from agent_soc.report import _md_escape, _md_table_code

    path = "/tmp/pa th|pipe`tick/ünïcøde.jsonl"
    rule = "RULE|`NAME"
    title = "Title | with `ticks` and spaces ü"
    finding = Finding(
        rule=rule,
        severity=Severity.MEDIUM,
        category="cat",
        title=title,
        description="d",
        evidence=Evidence(path=path, line=3, location="tool_input.command"),
    )
    report = build_report([], [finding], generated_at="2026-01-01T00:00:00Z")
    md = report_to_markdown(report)
    lines = md.splitlines()
    header = "| Severity | Rule | Title | Count | First evidence |"
    start = lines.index(header)
    row = lines[start + 2]

    expected = (
        f"| {_md_escape('medium')} | {_md_table_code(rule)} | {_md_escape(title)} | {_md_escape(1)} | "
        f"{_md_table_code(f'{path}:3')} |"
    )
    assert row == expected
    assert "\n" not in row
    assert "ünïcøde" in row

def test_markdown_findings_by_rule_table_strips_tool_status_suffix() -> None:
    from agent_soc.models import Evidence, Finding, Severity
    from agent_soc.report import _md_escape

    findings = [
        Finding(
            rule="DESTRUCTIVE_RM",
            severity=Severity.HIGH,
            category="destructive-command",
            title="Recursive forced deletion [tool: failed]",
            description="d",
            evidence=Evidence(path="/tmp/a.jsonl", line=1, location="tool_input.command"),
        ),
        Finding(
            rule="DESTRUCTIVE_RM",
            severity=Severity.HIGH,
            category="destructive-command",
            title="Recursive forced deletion [tool: completed]",
            description="d",
            evidence=Evidence(path="/tmp/b.jsonl", line=2, location="tool_input.command"),
        ),
        Finding(
            rule="DESTRUCTIVE_RM",
            severity=Severity.HIGH,
            category="destructive-command",
            title="Recursive forced deletion [tool: completed]",
            description="d",
            evidence=Evidence(path="/tmp/c.jsonl", line=3, location="tool_input.command"),
        ),
        Finding(
            rule="CUSTOM_RULE",
            severity=Severity.HIGH,
            category="other",
            title="Keep [important] note [tool: unknown]",
            description="d",
            evidence=Evidence(path="/tmp/d.jsonl", line=4, location="tool_input.command"),
        ),
    ]
    report = build_report([], findings, generated_at="2026-01-01T00:00:00Z")
    md = report_to_markdown(report)
    lines = md.splitlines()
    header = "| Severity | Rule | Title | Count | First evidence |"
    start = lines.index(header)
    rows = []
    for line in lines[start + 2 :]:
        if not line.startswith("|"):
            break
        rows.append(line)

    assert rows == [
        "| high | `DESTRUCTIVE_RM` | Recursive forced deletion | 3 | `/tmp/a.jsonl:1` |",
        f"| high | `CUSTOM_RULE` | {_md_escape('Keep [important] note')} | 1 | `/tmp/d.jsonl:4` |",
    ]
    # Full titles remain unchanged in findings sections and JSON.
    assert report["findings"][0]["title"] == "Recursive forced deletion [tool: failed]"
    assert "Recursive forced deletion \\[tool: failed\\]" in md
def test_report_baseline_suppressed_only_when_requested() -> None:
    report = build_report([], [], generated_at="2026-01-01T00:00:00Z")
    assert "baseline_suppressed" not in report["summary"]
    md = report_to_markdown(report)
    assert "Findings suppressed by baseline" not in md

    report0 = build_report([], [], generated_at="2026-01-01T00:00:00Z", baseline_suppressed=0)
    assert report0["summary"]["baseline_suppressed"] == 0
    assert isinstance(report0["summary"]["baseline_suppressed"], int)
    md0 = report_to_markdown(report0)
    assert "- Findings suppressed by baseline: **0**" in md0
    # Without baseline the summary has the original keys only.
    assert list(report["summary"].keys()) == [
        "findings",
        "by_severity",
        "by_category",
        "rules_triggered",
        "sessions_scanned",
        "tool_calls_analyzed",
    ]

def test_report_to_markdown_empty_category_row() -> None:
    report = build_report([], [], generated_at="2026-01-01T00:00:00Z")
    md = report_to_markdown(report)
    assert "| Category | Count |" in md
    assert "| (none) | 0 |" in md


def test_report_to_markdown_includes_category_counts() -> None:
    report = build_report([], [], generated_at="2026-01-01T00:00:00Z")
    report["summary"]["by_category"] = {"secret-exposure": 2, "persistence": 1}
    md = report_to_markdown(report)
    assert "| Category | Count |" in md
    assert "| persistence | 1 |" in md
    assert "| secret-exposure | 2 |" in md
