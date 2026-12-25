"""Report construction (JSON) and Markdown rendering."""

from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from typing import Any

from . import SCHEMA_VERSION, TOOL_NAME, __version__
from .models import Finding, Session, Severity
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
    "Supports Claude Code JSONL, Codex JSONL/JSONL.zst, and OpenCode SQLite "
    "legacy session/part tables. Live OpenCode WAL reads are best-effort and may "
    "race a concurrent writer; newer OpenCode session_v2 tables and other agent "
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
        if isinstance(value, str) and key != "excerpt":
            record[key] = mask_credentials(value)
    return record


def _finding_to_dict(finding: Finding) -> dict[str, Any]:
    record = _mask_metadata(finding.to_dict())
    _mask_metadata(record["evidence"])
    for related in record["related_evidence"]:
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


def build_report(
    sessions: list[Session],
    findings: list[Finding],
    warnings: list[str] | None = None,
    generated_at: str | None = None,
    *,
    coverage: dict[str, Any] | None = None,
) -> dict[str, Any]:
    ordered = sorted(
        findings,
        key=lambda f: (-f.severity.rank, f.evidence.path, f.evidence.line, f.rule),
    )
    for index, finding in enumerate(ordered, start=1):
        finding.finding_id = f"ASOC-{index:04d}"

    by_severity = {sev.value: 0 for sev in Severity}
    for finding in ordered:
        by_severity[finding.severity.value] += 1

    report: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "tool": {"name": TOOL_NAME, "version": __version__},
        "generated_at": generated_at
        or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "summary": {
            "findings": len(ordered),
            "by_severity": by_severity,
            "rules_triggered": sorted({f.rule for f in ordered}),
            "sessions_scanned": len(sessions),
            "tool_calls_analyzed": sum(len(s.tool_calls) for s in sessions),
        },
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
    pad = " " if value.startswith("`") or value.endswith("`") else ""
    return f"{fence}{pad}{value}{pad}{fence}"


def _md_block(text: object) -> list[str]:
    """Fenced code block whose fence is longer than any backtick run inside."""
    value = _plain(text)
    longest = max((len(run) for run in _BACKTICK_RUN_RE.findall(value)), default=0)
    fence = "`" * max(3, longest + 1)
    return [f"{fence}text", value, fence]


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
    lines.append("")
    lines.append("| Severity | Count |")
    lines.append("| --- | --- |")
    for sev in ("critical", "high", "medium", "low", "info"):
        lines.append(f"| {sev} | {summary['by_severity'].get(sev, 0)} |")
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
            lines.append(f"**Remediation:** {_md_line(f['remediation'])}")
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


def rules_as_dicts() -> list[dict[str, Any]]:
    return [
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
