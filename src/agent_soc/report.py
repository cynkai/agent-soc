"""Report construction (JSON) and Markdown rendering."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Any

from . import SCHEMA_VERSION, TOOL_NAME, __version__
from .models import Finding, Session, Severity
from .redact import compact_path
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
    "OpenCode locations are SQLite part.rowid (legacy) or session_part rowid (v2). "
    "Codex wrappers use literal JSON matching only and may include unexecuted code. Patch targets count "
    "as separate writes, including deletes and moves. "
    "session_v2/session_message/session_part tables used by newer OpenCode builds are now parsed.",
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


def build_report(
    sessions: list[Session],
    findings: list[Finding],
    warnings: list[str] | None = None,
    generated_at: str | None = None,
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

    return {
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
        "sessions": [_session_to_dict(s) for s in sessions],
        "findings": [f.to_dict() for f in ordered],
        "limitations": list(LIMITATIONS),
        "warnings": list(warnings or []),
    }


def report_to_json(report: dict[str, Any]) -> str:
    return json.dumps(report, indent=2, ensure_ascii=False) + "\n"


def _md_escape(text: str) -> str:
    return text.replace("|", "\\|").replace("\n", " ")


def report_to_markdown(report: dict[str, Any]) -> str:
    lines: list[str] = []
    tool = report["tool"]
    summary = report["summary"]
    lines.append("# agent-soc session audit report")
    lines.append("")
    lines.append(
        f"Generated {report['generated_at']} · {tool['name']} {tool['version']} · "
        f"schema {report['schema_version']}"
    )
    lines.append("")
    lines.append(
        "> Local-only audit of recorded agent transcripts. Excerpts are masked; "
        "findings are evidence indicators, not proof of compromise."
    )
    lines.append("")

    lines.append("## Summary")
    lines.append("")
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
                "| `{}` | {} | {} | {} | {} |".format(
                    _md_escape(s["transcript"]),
                    s["source"],
                    _md_escape(s["session_id"] or "-"),
                    s["events"],
                    s["tool_calls"],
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
            f"### [{f['severity'].upper()}] {f['id']} · {f['rule']} — {f['title']}"
        )
        lines.append("")
        lines.append(f"- **Category:** {f['category']}")
        lines.append(f"- **Confidence:** {f['confidence']}")
        location = f"`{ev['transcript']}:{ev['line']}` ({ev['location']}"
        if ev.get("tool"):
            location += f", tool `{ev['tool']}`"
        location += ")"
        lines.append(f"- **Evidence location:** {location}")
        if ev.get("timestamp"):
            lines.append(f"- **Transcript timestamp:** {ev['timestamp']}")
        if ev.get("session_id"):
            lines.append(f"- **Session ID:** `{ev['session_id']}`")
        if ev.get("matched"):
            lines.append(f"- **Match:** `{ev['matched']}`")
        lines.append("")
        lines.append(f"{f['description']}")
        lines.append("")
        if ev.get("excerpt"):
            lines.append("```text")
            lines.append(ev["excerpt"])
            lines.append("```")
            lines.append("")
        for rel in f.get("related_evidence", []):
            lines.append(
                f"- **Related evidence:** `{rel['transcript']}:{rel['line']}` "
                f"({rel['location']}, matched `{rel.get('matched', '-')}`): "
                f"`{rel.get('excerpt', '')}`"
            )
        if f.get("related_evidence"):
            lines.append("")
        if f.get("remediation"):
            lines.append(f"**Remediation:** {f['remediation']}")
            lines.append("")

    lines.append("## Limitations")
    lines.append("")
    for item in report["limitations"]:
        lines.append(f"- {item}")
    lines.append("")

    lines.append("## Rule Catalog")
    lines.append("")
    lines.append("| Rule | Category | Default severity | What it detects |")
    lines.append("| --- | --- | --- | --- |")
    for rule in RULES:
        lines.append(
            f"| `{rule.id}` | {rule.category} | {rule.default_severity.value} | "
            f"{_md_escape(rule.description)} |"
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
