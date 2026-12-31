"""Report construction (JSON) and Markdown/CSV rendering."""

from __future__ import annotations

import csv
import json
import re
from datetime import datetime, timezone
from io import StringIO
from typing import Any
from urllib.parse import quote

from . import SCHEMA_VERSION, TOOL_NAME, __version__
from .models import Finding, Session, Severity, agent_label
from .parsers.bounded import LIMIT_WARNING
from .redact import compact_path, mask_credentials
from .rules import RULES

LIMITATIONS: tuple[str, ...] = (
    "Pattern-based secret detection covers known credential formats and simple "
    "key=value assignments; novel formats, partial values, and encoded/encrypted "
    "secrets can be missed.",
    "Shell analysis is syntactic, not a full shell parser: obfuscation, variables, "
    "aliases, scripts, interpreters, and non-Bash tools can evade detection, and "
    "benign text that resembles a command can be flagged.",
    "Workspace scope is inferred from the session cwd in the transcript or from "
    "--workspace; legitimate work outside it is flagged, and writes performed by "
    "scripts or subprocesses may not be attributed to the agent.",
    "Network findings are based on commands/URLs, not packets: whether data was "
    "actually sent, and what an HTTPS payload contained, is not verified.",
    "Transcripts can be incomplete, truncated, edited, or use undocumented formats; "
    "a report with no findings does not prove that a session was safe.",
    "agent-soc only reads transcripts (local-first, no network calls); it does not "
    "block or modify agent activity, so agents or tools that are not recorded in the "
    "transcript are out of scope.",
    "Supports Claude Code JSONL, Codex JSONL/JSONL.zst, Gemini CLI JSON session files, "
    "Copilot CLI JSONL event logs, Cline/Roo Code JSON task transcripts, and OpenCode "
    "SQLite session/part and session_v2/session_message/session_part tables. Live OpenCode "
    "WAL reads are best-effort and may race a concurrent writer; other agent "
    "formats are not yet parsed.",
)


def _session_to_dict(session: Session) -> dict[str, Any]:
    return {
        "source": session.source,
        "transcript": compact_path(session.path),
        "session_id": session.session_id,
        "cwd": compact_path(session.cwd) if session.cwd else None,
        "started_at": session.started_at,
        "ended_at": session.ended_at,
        "events": session.event_count,
        "tool_calls": len(session.tool_calls),
    }


def _mask_metadata(record: dict[str, Any]) -> dict[str, Any]:
    """Mask freshly serialized fields, leaving source objects intact."""
    for key, value in record.items():
        if isinstance(value, str):
            record[key] = mask_credentials(value)
    return record


def _finding_to_dict(finding: Finding) -> dict[str, Any]:
    from .baseline import finding_fingerprint

    record = _mask_metadata(finding.to_dict())
    record["fingerprint"] = finding_fingerprint(finding)
    evidence = record["evidence"]
    evidence["transcript"] = mask_credentials(compact_path(evidence.get("transcript") or ""))
    _mask_metadata(evidence)
    for related in record["related_evidence"]:
        related["transcript"] = mask_credentials(compact_path(related.get("transcript") or ""))
        _mask_metadata(related)
    return record


def build_coverage(
    sessions: list[Session],
    *,
    skipped_files: int = 0,
    partial_records: bool = False,
) -> dict[str, Any]:
    empty = sum(not s.tool_calls for s in sessions)
    return {
        "sessions": len(sessions),
        "sessions_without_tool_calls": empty,
        "tool_calls": sum(len(s.tool_calls) for s in sessions),
        "skipped_files": skipped_files,
        "partial_records": partial_records,
        "incomplete": not sessions or bool(skipped_files or partial_records or empty),
    }


def build_scan_warnings(
    pre_scan_warnings: list[str] | None = None,
    *,
    skipped_files: int = 0,
    partial_records: bool = False,
    read_limit: bool = False,
    sessions_without_tool_calls: int = 0,
) -> list[str]:
    warnings = list(pre_scan_warnings or [])
    if read_limit:
        warnings.append(LIMIT_WARNING + " exceeded. Remaining records were not scanned.")
    if skipped_files:
        warnings.append(
            f"Incomplete audit: {skipped_files} input file(s) skipped. "
            "Check format and permissions, then retry individually."
        )
    if partial_records:
        warnings.append(
            "Incomplete audit: some records could not be parsed. "
            "Check for truncated or malformed data."
        )
    if sessions_without_tool_calls:
        warnings.append(
            f"{sessions_without_tool_calls} session(s) had no recognized tool calls. "
            "Check the selected files and recording format before relying on results."
        )
    return warnings


def _finding_sort_key(finding: Finding) -> tuple:
    return (
        -finding.severity.rank,
        finding.evidence.path,
        finding.evidence.line,
        finding.rule,
        finding.evidence.location,
        finding.evidence.matched or "",
        finding.evidence.session_id or "",
        finding.evidence.tool_use_id or "",
        finding.finding_id or "",
    )


def _dedupe_findings(findings: list[Finding]) -> list[Finding]:
    seen: set[tuple[object, ...]] = set()
    out: list[Finding] = []
    for f in findings:
        key = (
            f.rule,
            f.evidence.session_id,
            f.evidence.path,
            f.evidence.line,
            f.evidence.tool_use_id,
            f.title,
            f.evidence.location,
            f.evidence.matched,
            f.evidence.excerpt,
        )
        if key in seen:
            continue
        seen.add(key)
        out.append(f)
    return out


def build_report(
    sessions: list[Session],
    findings: list[Finding],
    warnings: list[str] | None = None,
    generated_at: str | None = None,
    *,
    coverage: dict[str, Any] | None = None,
    baseline_suppressed: int | None = None,
) -> dict[str, Any]:
    ordered = sorted(_dedupe_findings(findings), key=_finding_sort_key)
    for index, finding in enumerate(ordered, start=1):
        finding.finding_id = f"ASOC-{index:04d}"

    by_severity = {sev.value: 0 for sev in Severity}
    for finding in ordered:
        by_severity[finding.severity.value] += 1

    by_category: dict[str, int] = {}
    for finding in ordered:
        cat = finding.category
        by_category[cat] = by_category.get(cat, 0) + 1
    summary: dict[str, Any] = {
        "findings": len(ordered),
        "by_severity": by_severity,
        "by_category": by_category,
        "rules_triggered": sorted({f.rule for f in ordered}),
        "sessions_scanned": len(sessions),
        "tool_calls_analyzed": sum(len(s.tool_calls) for s in sessions),
    }
    if baseline_suppressed is not None:
        summary["baseline_suppressed"] = baseline_suppressed

    report: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "tool": {"name": TOOL_NAME, "version": __version__},
        "generated_at": generated_at
        or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "summary": summary,
        "sessions": [_mask_metadata(_session_to_dict(s)) for s in sessions],
        "findings": [_finding_to_dict(f) for f in ordered],
        "limitations": list(LIMITATIONS),
        "warnings": [mask_credentials(warning) for warning in warnings or []],
        "coverage": coverage if coverage is not None else build_coverage(sessions),
    }
    return report


def report_to_json(report: dict[str, Any]) -> str:
    text = json.dumps(report, indent=2, ensure_ascii=False)
    # JSON strings from a transcript can contain lone surrogates (a "\ud800"
    # escape decodes to one), which no UTF-8 writer can encode. Replace them so
    # the report is always printable.
    return text.encode("utf-8", "replace").decode("utf-8") + "\n"


# Transcript fields are attacker-controlled text that ends up in a document a
# human or another agent reads. Strip terminal escape sequences so a report can
# never drive the terminal it is printed to, and neutralize Markdown structure
# (code fences, inline backticks, table pipes) so evidence cannot break out.
_ANSI_ESCAPE_RE = re.compile(
    r"\x1b\[[0-?]*[ -/]*[@-~]"  # CSI
    r"|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)?"  # OSC
    r"|\x1b[@-Z\\-_]"  # two-character escapes
)
_CONTROL_RE = re.compile(
    # C0/C1 controls, lone surrogates, Unicode line/paragraph separators,
    # zero-width and bidirectional formatting characters (visual spoofing).
    r"[\x00-\x08\x0b-\x1f\x7f-\x9f\ud800-\udfff"
    r"\u200b-\u200f\u2028-\u202e\u2060-\u2069\ufeff]"
)
_BACKTICK_RUN_RE = re.compile(r"`+")


def _plain(text: object) -> str:
    """Remove ANSI sequences and replace remaining control characters."""
    cleaned = _ANSI_ESCAPE_RE.sub("", str(text))
    return _CONTROL_RE.sub("\ufffd", cleaned)


def _md_line(text: object) -> str:
    return _plain(text).replace("\r", " ").replace("\n", " ")


def _md_escape(text: object) -> str:
    """Keep transcript text from introducing links, images, HTML or code."""
    return re.sub(r"([\\|`\[\]<>])", r"\\\1", _md_line(text))


def _md_table_code(text: object) -> str:
    # GFM splits table cells before interpreting inline code spans.
    return _md_code(text).replace("|", "\\|")


def _md_code(text: object) -> str:
    """Inline code span that survives backticks in the content."""
    value = _md_line(text)
    longest = max((len(run) for run in _BACKTICK_RUN_RE.findall(value)), default=0)
    fence = "`" * (longest + 1)
    # CommonMark strips one paired space unless the span contains only spaces.
    paired_spaces = value.startswith(" ") and value.endswith(" ") and bool(value.strip(" "))
    pad = " " if value.startswith("`") or value.endswith("`") or paired_spaces else ""
    return f"{fence}{pad}{value}{pad}{fence}"


def _md_block(text: object) -> list[str]:
    """Fenced code block whose fence is longer than any backtick run inside."""
    value = _plain(text)
    longest = max((len(run) for run in _BACKTICK_RUN_RE.findall(value)), default=0)
    fence = "`" * max(3, longest + 1)
    return [f"{fence}text", value, fence]


_KNOWN_TOOL_OUTCOMES = ("completed", "failed", "denied", "pending", "unknown")


def _strip_tool_status_suffix(title: str) -> str:
    for outcome in _KNOWN_TOOL_OUTCOMES:
        suffix = f" [tool: {outcome}]"
        if title.endswith(suffix):
            return title[: -len(suffix)]
    return title


def _findings_by_rule_rows(findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    groups: dict[tuple[str, str], dict[str, Any]] = {}
    for finding in findings:
        severity = str(finding.get("severity", ""))
        rule = str(finding.get("rule", ""))
        key = (severity, rule)
        if key not in groups:
            evidence = finding.get("evidence") or {}
            transcript = evidence.get("transcript") or ""
            line = evidence.get("line", "")
            groups[key] = {
                "severity": severity,
                "rule": rule,
                "title": _strip_tool_status_suffix(str(finding.get("title", ""))),
                "count": 0,
                "first_evidence": f"{transcript}:{line}",
                "_rank": -Severity.parse(severity).rank,
            }
        groups[key]["count"] += 1
    rows = list(groups.values())
    rows.sort(key=lambda row: (row["_rank"], -int(row["count"]), str(row["rule"])))
    for row in rows:
        row.pop("_rank", None)
    return rows


def report_to_markdown(report: dict[str, Any]) -> str:
    lines: list[str] = []
    tool = report["tool"]
    summary = report["summary"]
    lines.append("# agent-soc session audit report")
    lines.append("")
    lines.append(
        f"Generated {_md_escape(report['generated_at'])} · {_md_escape(tool['name'])} "
        f"{_md_escape(tool['version'])} · schema {_md_escape(report['schema_version'])}"
    )
    lines.append("")
    lines.append(
        "> Local-only audit of recorded agent transcripts. Excerpts are masked; "
        "findings are evidence indicators, not proof of compromise."
    )
    lines.append("")

    lines.append("## Summary")
    lines.append("")
    if "coverage" in report:
        coverage = report["coverage"]
        status = "incomplete" if coverage["incomplete"] else "complete"
        lines.append(f"- Audit coverage: **{status}**")
        lines.append(f"- Skipped files: **{coverage['skipped_files']}**")
        lines.append(f"- Sessions without tool calls: **{coverage['sessions_without_tool_calls']}**")
        lines.append(f"- Partial records: **{'yes' if coverage['partial_records'] else 'no'}**")
    lines.append(f"- Sessions scanned: **{summary['sessions_scanned']}**")
    lines.append(f"- Tool calls analyzed: **{summary['tool_calls_analyzed']}**")
    lines.append(f"- Findings: **{summary['findings']}**")
    if "baseline_suppressed" in summary:
        lines.append(f"- Findings suppressed by baseline: **{summary['baseline_suppressed']}**")
    lines.append("")
    lines.append("| Category | Count |")
    lines.append("| --- | --- |")
    by_category = summary.get("by_category", {})
    if by_category:
        for cat in sorted(by_category):
            lines.append(f"| {cat} | {by_category[cat]} |")
    else:
        lines.append("| (none) | 0 |")
    lines.append("")
    lines.append("| Severity | Count |")
    lines.append("| --- | --- |")
    for sev in ("critical", "high", "medium", "low", "info"):
        lines.append(f"| {sev} | {summary['by_severity'].get(sev, 0)} |")
    lines.append("")

    findings = report.get("findings") or []
    if findings:
        lines.append("### Findings by rule")
        lines.append("")
        lines.append("| Severity | Rule | Title | Count | First evidence |")
        lines.append("| --- | --- | --- | --- | --- |")
        for row in _findings_by_rule_rows(findings):
            severity = mask_credentials(str(row["severity"]))
            rule = mask_credentials(str(row["rule"]))
            title = mask_credentials(str(row["title"]))
            count = mask_credentials(str(row["count"]))
            first_evidence = mask_credentials(str(row["first_evidence"]))
            lines.append(
                "| {} | {} | {} | {} | {} |".format(
                    _md_escape(severity),
                    _md_table_code(rule),
                    _md_escape(title),
                    _md_escape(count),
                    _md_table_code(first_evidence),
                )
            )
        lines.append("")

    lines.append("## Sessions")
    lines.append("")
    if report["sessions"]:
        lines.append("| Transcript | Source | Session | Events | Tool calls |")
        lines.append("| --- | --- | --- | --- | --- |")
        for s in report["sessions"]:
            lines.append(
                "| {} | {} | {} | {} | {} |".format(
                    _md_table_code(s["transcript"]),
                    _md_escape(s["source"]),
                    _md_table_code(s["session_id"] or "-"),
                    _md_escape(s["events"]),
                    _md_escape(s["tool_calls"]),
                )
            )
    else:
        lines.append("_No sessions were parsed._")
    lines.append("")

    if report.get("warnings"):
        lines.append("## Warnings")
        lines.append("")
        for warning in report["warnings"]:
            lines.append(f"- {_md_escape(warning)}")
        lines.append("")

    lines.append("## Findings")
    lines.append("")
    if not report["findings"]:
        lines.append(
            "No findings matched the current rule set. This does **not** prove the "
            "session was safe; see Limitations."
        )
        lines.append("")
    for f in report["findings"]:
        ev = f["evidence"]
        lines.append(
            f"### [{_md_escape(f['severity'].upper())}] {_md_escape(f['id'])} · "
            f"{_md_escape(f['rule'])} — {_md_escape(f['title'])}"
        )
        lines.append("")
        lines.append(f"- **Category:** {_md_escape(f['category'])}")
        lines.append(f"- **Confidence:** {_md_escape(f['confidence'])}")
        location = _md_code(f"{ev['transcript']}:{ev['line']}")
        location += f" ({_md_escape(ev['location'])}"
        if ev.get("tool"):
            location += f", tool {_md_code(ev['tool'])}"
        location += ")"
        lines.append(f"- **Evidence location:** {location}")
        if ev.get("source"):
            lines.append(f"- **Agent:** {_md_escape(agent_label(str(ev['source'])))}")
        if ev.get("timestamp"):
            lines.append(f"- **Transcript timestamp:** {_md_escape(ev['timestamp'])}")
        if ev.get("session_id"):
            lines.append(f"- **Session ID:** {_md_code(ev['session_id'])}")
        if ev.get("matched"):
            lines.append(f"- **Match:** {_md_code(ev['matched'])}")
        lines.append("")
        lines.append(_md_escape(f["description"]))
        lines.append("")
        if ev.get("excerpt"):
            lines.extend(_md_block(ev["excerpt"]))
            lines.append("")
        for rel in f.get("related_evidence", []):
            related_location = _md_code(f"{rel['transcript']}:{rel['line']}")
            lines.append(
                f"- **Related evidence:** {related_location} "
                f"({_md_escape(rel['location'])}, matched {_md_code(rel.get('matched', '-'))}): "
                f"{_md_code(rel.get('excerpt', ''))}"
            )
        if f.get("related_evidence"):
            lines.append("")
        if f.get("remediation"):
            # Built-in advice is trusted Markdown. A policy file is not.
            advice = _md_escape if f["category"] == "custom" else _md_line
            lines.append(f"**Remediation:** {advice(f['remediation'])}")
            lines.append("")

    lines.append("## Limitations")
    lines.append("")
    for item in report["limitations"]:
        lines.append(f"- {_md_line(item)}")
    lines.append("")

    lines.append("## Rule Catalog")
    lines.append("")
    lines.append("| Rule | Category | Default severity | What it detects |")
    lines.append("| --- | --- | --- | --- |")
    for rule in RULES:
        # Static catalog entries use trusted inline code formatting.
        description = _md_line(rule.description).replace("|", "\\|")
        lines.append(
            f"| {_md_code(rule.id)} | {_md_escape(rule.category)} | "
            f"{_md_escape(rule.default_severity.value)} | "
            f"{description} |"
        )
    lines.append("")
    return "\n".join(lines)


SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
SARIF_VERSION = "2.1.0"

_SARIF_LEVEL = {
    "critical": "error",
    "high": "error",
    "medium": "warning",
    "low": "note",
    "info": "none",
}
_SARIF_SECURITY_SEVERITY = {
    "critical": "9.0",
    "high": "8.0",
    "medium": "6.0",
    "low": "3.0",
    "info": "0.0",
}


def _sarif_uri(path: str) -> str:
    return quote(path, safe="/", errors="surrogatepass")


def report_to_sarif(report: dict[str, Any]) -> str:
    """Render a masked agent-soc report as SARIF 2.1.0 JSON."""
    rules_by_id = {r.id: r for r in RULES}
    # SARIF has one security score per rule. Use the highest remaining
    # result severity after policy overrides, filters and baseline suppression.
    highest: dict[str, Severity] = {}
    custom: dict[str, dict[str, Any]] = {}
    for finding in report.get("findings", []):
        rule_id = finding["rule"]
        if finding["category"] == "custom":
            custom.setdefault(rule_id, finding)
        severity = Severity(finding["severity"])
        if rule_id not in highest or severity.rank > highest[rule_id].rank:
            highest[rule_id] = severity

    sarif_rules: list[dict[str, Any]] = []
    rule_index: dict[str, int] = {}
    for rule_id, severity in highest.items():
        rule_index[rule_id] = len(sarif_rules)
        info = rules_by_id.get(rule_id)
        if rule_id in custom:
            title = _strip_tool_status_suffix(custom[rule_id]["title"])
            advice = custom[rule_id].get("remediation")
            sarif_rules.append(
                {
                    "id": rule_id,
                    "name": rule_id,
                    "shortDescription": {"text": title},
                    "fullDescription": {"text": f"{title}. Custom rule from the policy file."},
                    "help": {"text": advice or "Review the cited transcript lines."},
                    "defaultConfiguration": {"level": _SARIF_LEVEL[severity.value]},
                    "properties": {
                        "category": "custom",
                        "security-severity": _SARIF_SECURITY_SEVERITY[severity.value],
                        "tags": ["security", "custom"],
                    },
                }
            )
            continue
        if info is None:
            sarif_rules.append({"id": rule_id})
            continue
        sarif_rules.append(
            {
                "id": info.id,
                "name": info.id,
                "shortDescription": {"text": info.title},
                "fullDescription": {"text": info.description},
                "help": {"text": f"{info.remediation} Limitation: {info.limitations}"},
                "defaultConfiguration": {"level": _SARIF_LEVEL[info.default_severity.value]},
                "properties": {
                    "category": info.category,
                    "defaultSeverity": info.default_severity.value,
                    "security-severity": _SARIF_SECURITY_SEVERITY[severity.value],
                    "tags": ["security", info.category],
                },
            }
        )

    results: list[dict[str, Any]] = []
    for finding in report.get("findings", []):
        evidence = finding["evidence"]
        message_parts = [finding["title"]]
        description = finding.get("description")
        if description:
            message_parts.append(description)
        matched = evidence.get("matched")
        if matched:
            message_parts.append(f"Matched: {matched}")
        excerpt = evidence.get("excerpt")
        if excerpt:
            message_parts.append(f"Excerpt: {excerpt}")
        remediation = finding.get("remediation")
        if remediation:
            message_parts.append(f"Remediation: {remediation}")
        start_line = int(evidence["line"])
        if start_line < 1:
            start_line = 1
        result: dict[str, Any] = {
            "ruleId": finding["rule"],
            "ruleIndex": rule_index[finding["rule"]],
            "level": _SARIF_LEVEL[finding["severity"]],
            "message": {"text": " ".join(message_parts)},
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": _sarif_uri(evidence["transcript"])},
                        "region": {"startLine": start_line},
                    }
                }
            ],
            "properties": {
                "findingId": finding["id"],
                "category": finding["category"],
                "confidence": finding["confidence"],
                "severity": finding["severity"],
                "locationKind": evidence["location"],
            },
        }
        if remediation:
            result["properties"]["remediation"] = remediation
        fingerprint = finding.get("fingerprint")
        if fingerprint:
            result["properties"]["fingerprint"] = fingerprint
            result["partialFingerprints"] = {"agentSoc/v1": fingerprint}
        source = evidence.get("source")
        if source:
            result["properties"]["agent"] = agent_label(source)
            result["properties"]["source"] = source
        tool = evidence.get("tool")
        if tool:
            result["properties"]["tool"] = tool
        session_id = evidence.get("session_id")
        if session_id:
            result["properties"]["sessionId"] = session_id
        timestamp = evidence.get("timestamp")
        if timestamp:
            result["properties"]["timestamp"] = timestamp
        related = finding.get("related_evidence") or []
        if related:
            result["relatedLocations"] = []
            for index, rel in enumerate(related):
                rel_line = int(rel["line"])
                if rel_line < 1:
                    rel_line = 1
                related_loc: dict[str, Any] = {
                    "id": index,
                    "physicalLocation": {
                        "artifactLocation": {"uri": _sarif_uri(rel["transcript"])},
                        "region": {"startLine": rel_line},
                    },
                    "message": {"text": rel.get("excerpt", "") or rel.get("matched", "")},
                    "properties": {"locationKind": rel["location"]},
                }
                rel_tool = rel.get("tool")
                if rel_tool:
                    related_loc["properties"]["tool"] = rel_tool
                result["relatedLocations"].append(related_loc)
        results.append(result)

    sarif = {
        "$schema": SARIF_SCHEMA,
        "version": SARIF_VERSION,
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": report["tool"]["name"],
                        "version": report["tool"]["version"],
                        "informationUri": "https://github.com/cynkai/agent-soc",
                        "rules": sarif_rules,
                    }
                },
                "results": results,
                "invocations": [
                    {
                        "executionSuccessful": True,
                        "endTimeUtc": report["generated_at"],
                    }
                ],
                "properties": {
                    "coverage": report.get("coverage", {}),
                    "warnings": report.get("warnings", []),
                },
            }
        ],
    }
    text = json.dumps(sarif, indent=2, ensure_ascii=False)
    return text.encode("utf-8", "replace").decode("utf-8") + "\n"


def report_to_junit(report: dict[str, Any]) -> str:
    """Render a masked agent-soc report as deterministic JUnit XML.

    Each finding becomes a failing testcase. Only metadata, masked titles and
    remediation guidance are included; transcript excerpts and matched text are
    intentionally omitted from JUnit output.
    """
    findings = report.get("findings", [])
    summary = report.get("summary", {})
    tool = report.get("tool", {})
    coverage = report.get("coverage", {})
    total = len(findings)

    lines = [
        '<?xml version="1.0" encoding="UTF-8"?>',
        (
            f'<testsuites name="agent-soc" tests="{total}" failures="{total}" '
            f'errors="0" skipped="0" time="0">'
        ),
        (
            f'  <testsuite name="agent-soc" tests="{total}" failures="{total}" '
            f'errors="0" skipped="0" time="0" '
            f'timestamp="{_xml_text(report.get("generated_at", ""), attribute=True)}">'
        ),
        "    <properties>",
    ]

    properties: list[tuple[str, object]] = [
        ("tool", tool.get("name", "")),
        ("tool.version", tool.get("version", "")),
        ("schema_version", report.get("schema_version", "")),
        ("generated_at", report.get("generated_at", "")),
        ("findings", summary.get("findings", total)),
    ]
    by_severity = summary.get("by_severity", {})
    for level in ("critical", "high", "medium", "low", "info"):
        properties.append((f"by_severity.{level}", by_severity.get(level, 0)))
    properties.extend(
        [
            ("sessions_scanned", summary.get("sessions_scanned", 0)),
            ("tool_calls_analyzed", summary.get("tool_calls_analyzed", 0)),
            ("rules_triggered", ", ".join(summary.get("rules_triggered", []))),
        ]
    )
    if "baseline_suppressed" in summary:
        properties.append(("baseline_suppressed", summary["baseline_suppressed"]))
    for key in (
        "sessions",
        "sessions_without_tool_calls",
        "tool_calls",
        "skipped_files",
        "partial_records",
        "incomplete",
    ):
        if key in coverage:
            value = coverage[key]
            if isinstance(value, bool):
                value = "true" if value else "false"
            properties.append((f"coverage.{key}", value))
    warnings = report.get("warnings", [])
    if warnings:
        properties.append(("warnings", "\n".join(str(warning) for warning in warnings)))

    for name, value in properties:
        lines.append(
            f'      <property name="{_xml_text(name, attribute=True)}" '
            f'value="{_xml_text(value, attribute=True)}"/>'
        )
    lines.append("    </properties>")

    for finding in findings:
        evidence = finding.get("evidence") or {}
        related = finding.get("related_evidence") or []
        rule = finding.get("rule", "")
        severity = finding.get("severity", "")
        category = finding.get("category", "")
        title = finding.get("title", "")
        transcript = evidence.get("transcript", "")
        line = evidence.get("line", "")
        details = [
            f"Finding: {finding.get('id', '')}",
            f"Rule: {rule}",
            f"Severity: {severity}",
            f"Category: {category}",
            f"Confidence: {finding.get('confidence', '')}",
            f"Transcript: {transcript}",
            f"Line: {line}",
            f"Location: {evidence.get('location', '')}",
        ]
        if evidence.get("source"):
            details.append(f"Agent: {agent_label(str(evidence['source']))}")
        if evidence.get("tool"):
            details.append(f"Tool: {evidence['tool']}")
        if evidence.get("session_id"):
            details.append(f"Session: {evidence['session_id']}")
        if evidence.get("timestamp"):
            details.append(f"Timestamp: {evidence['timestamp']}")
        description = finding.get("description")
        if description:
            details.append(f"Description: {description}")
        remediation = finding.get("remediation")
        if remediation:
            details.append(f"Remediation: {remediation}")
        for rel in related:
            related_bits = [
                f"{rel.get('transcript', '')}:{rel.get('line', '')}",
                f"location={rel.get('location', '')}",
            ]
            if rel.get("tool"):
                related_bits.append(f"tool={rel['tool']}")
            if rel.get("session_id"):
                related_bits.append(f"session={rel['session_id']}")
            details.append("Related: " + " ".join(related_bits))
        failure_message = f"[{severity}] {rule}: {title}"
        testcase_name = f"{finding.get('id', '')} {rule}"
        testcase_class = f"{category}.{rule}"
        lines.append(
            f'    <testcase name="{_xml_text(testcase_name, attribute=True)}" '
            f'classname="{_xml_text(testcase_class, attribute=True)}" '
            f'file="{_xml_text(transcript, attribute=True)}" '
            f'line="{_xml_text(line, attribute=True)}" time="0">'
        )
        lines.append(
            f'      <failure type="{_xml_text(severity, attribute=True)}" '
            f'message="{_xml_text(failure_message, attribute=True)}">'
            f"{_xml_text(chr(10).join(details))}</failure>"
        )
        lines.append("    </testcase>")

    lines.append("  </testsuite>")
    lines.append("</testsuites>")
    text = "\n".join(lines) + "\n"
    return text.encode("utf-8", "replace").decode("utf-8")


CSV_FIELDS = ("rule_id", "title", "severity", "category", "source", "session", "path", "line", "evidence")

# Spreadsheet apps evaluate a cell that starts with one of these characters
# as a formula, so such cells are prefixed with a single quote.
_CSV_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t")


def _csv_cell(value: object) -> str:
    """Coerce one report value to text that is safe inside a CSV cell."""
    if value is None:
        return ""
    text = _plain(mask_credentials(str(value)))
    if text[:1] in _CSV_FORMULA_PREFIXES:
        return "'" + text
    return text


def _csv_row(finding: dict[str, Any], source_by_transcript: dict[str, str] | None = None) -> list[str]:
    evidence = finding.get("evidence") or {}
    excerpt = evidence.get("excerpt") or ""
    matched = evidence.get("matched") or ""
    transcript = str(evidence.get("transcript", "") or "")
    source = evidence.get("source", "") or ""
    if not source and source_by_transcript:
        source = source_by_transcript.get(transcript, "")
    return [
        _csv_cell(finding.get("rule", "")),
        _csv_cell(finding.get("title", "")),
        _csv_cell(finding.get("severity", "")),
        _csv_cell(finding.get("category", "")),
        _csv_cell(source),
        _csv_cell(evidence.get("session_id", "") or ""),
        _csv_cell(transcript),
        _csv_cell(evidence.get("line", "")),
        _csv_cell(excerpt or matched),
    ]


def report_to_csv(report: dict[str, Any]) -> str:
    """Render a masked agent-soc report as CSV text.

    The header is rule_id,title,severity,category,source,session,path,line,evidence.
    csv.QUOTE_MINIMAL keeps commas, quotes and line breaks inside quoted cells.
    """
    source_by_transcript = {
        str(session.get("transcript") or ""): str(session.get("source") or "")
        for session in report.get("sessions") or []
        if session.get("transcript")
    }
    buffer = StringIO()
    writer = csv.writer(buffer, lineterminator="\n", quoting=csv.QUOTE_MINIMAL)
    writer.writerow(CSV_FIELDS)
    for finding in report.get("findings", []):
        writer.writerow(_csv_row(finding, source_by_transcript))
    text = buffer.getvalue()
    # Transcript strings can contain lone surrogates, which no UTF-8 writer
    # can encode. Replace them so the CSV is always writable.
    return text.encode("utf-8", "replace").decode("utf-8")


_XML_ESCAPES = {
    "&": "&amp;",
    "<": "&lt;",
    ">": "&gt;",
    '"': "&quot;",
    "'": "&apos;",
}


def _xml_text(value: object, *, attribute: bool = False) -> str:
    """Mask, sanitize and XML-escape report text for elements or attributes."""
    text = _plain(mask_credentials(str(value)))
    text = "".join(
        char
        for char in text
        if char in "\t\n\r"
        or "\x20" <= char <= "\ud7ff"
        or "\ue000" <= char <= "\ufffd"
        or "\U00010000" <= char <= "\U0010ffff"
    )
    escaped = "".join(_XML_ESCAPES.get(char, char) for char in text)
    if attribute:
        escaped = (
            escaped.replace("\r", "&#13;").replace("\n", "&#10;").replace("\t", "&#9;")
        )
    return escaped


def rules_as_dicts(custom_rules: tuple[Any, ...] = ()) -> list[dict[str, Any]]:
    items = [
        {
            "id": r.id,
            "title": r.title,
            "category": r.category,
            "default_severity": r.default_severity.value,
            "description": r.description,
            "remediation": r.remediation,
            "limitations": r.limitations,
        }
        for r in RULES
    ]
    for rule in custom_rules:
        target = rule.target
        items.append(
            {
                "id": rule.id,
                "title": rule.title,
                "category": "custom",
                "default_severity": rule.severity.value,
                "description": f"A custom policy rule matches a {target} value.",
                "remediation": rule.remediation,
                "limitations": (
                    f"Checks only the configured {target} target. "
                    "The rule pattern is configured locally and is not shown."
                ),
            }
        )
    return items
