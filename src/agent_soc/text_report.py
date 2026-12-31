"""Render a report for somebody who reads it in a terminal.

The Markdown report is for files and pull requests. In a terminal its tables and
escapes get in the way, and a long session needs hundreds of lines.
"""

from __future__ import annotations

import unicodedata
from typing import Any

from .key_formats import REVOCATION_URLS, service_label
from .models import Severity, agent_label
from .report import _md_line, _strip_tool_status_suffix

_COLORS = {"critical": "1;31", "high": "31", "medium": "33", "low": "36"}
# How many examples of one rule are shown.
_EXAMPLES = {"critical": 5, "high": 3, "medium": 2}
_INDENT = " " * 10


def _columns(text: str) -> int:
    return sum(2 if unicodedata.east_asian_width(char) in "WF" else 1 for char in text)


def _fit(text: str, width: int) -> str:
    """Cut a line that is wider than the terminal."""
    if _columns(text) <= width:
        return text
    kept, used = [], 1
    for char in text:
        used += _columns(char)
        if used > width:
            break
        kept.append(char)
    return "".join(kept).rstrip() + "…"


def _one_line(text: object) -> str:
    return " ".join(_md_line(text).split())


def _count(number: int, noun: str) -> str:
    return f"{number:,} {noun}" + ("" if number == 1 else "s")


def _session(finding: dict[str, Any]) -> tuple[str, str]:
    evidence = finding["evidence"]
    return str(evidence.get("transcript") or ""), str(evidence.get("session_id") or "")


def report_to_text(report: dict[str, Any], *, width: int = 80, color: bool = False) -> str:
    """Return the findings by rule, the most serious first, with a few examples of each."""

    def paint(text: str, code: str) -> str:
        return f"\x1b[{code}m{text}\x1b[0m" if color and code else text

    width = max(60, min(width, 120))
    summary = report["summary"]
    levels = [(level, count) for level, count in summary["by_severity"].items() if count]
    scope = (
        f"{_count(summary['tool_calls_analyzed'], 'tool call')} in "
        f"{_count(summary['sessions_scanned'], 'session')}"
    )
    lines = [f"agent-soc checked {scope}."]
    coverage = report.get("coverage") or {}
    warnings = [str(w) for w in (report.get("warnings") or []) if str(w).strip()]
    notes: list[str] = []
    if coverage.get("incomplete"):
        parts = []
        skipped = int(coverage.get("skipped_files") or 0)
        partial = coverage.get("partial_records")
        no_tools = int(coverage.get("sessions_without_tool_calls") or 0)
        if skipped:
            parts.append(_count(skipped, "skipped file"))
        if partial:
            parts.append("partial records")
        if no_tools:
            parts.append(_count(no_tools, "session without tool calls"))
        detail = f" ({', '.join(parts)})" if parts else ""
        notes.append(f"Coverage incomplete{detail}.")
    for warning in warnings:
        notes.append(f"Warning: {_one_line(warning)}")
    if not levels:
        lines.extend(notes)
        lines.append("No findings. That does not prove that a session was safe.")
        lines.append("Leads to check, not proof. See --format md or --format html")
        return "\n".join(lines) + "\n"
    lines += ["  ".join(paint(f"{count:,} {level}", _COLORS.get(level, "")) for level, count in levels)]
    lines.extend(notes)
    lines.append("")

    groups: dict[tuple[str, str], list[dict[str, Any]]] = {}
    for finding in report["findings"]:
        groups.setdefault((finding["severity"], finding["rule"]), []).append(finding)
    several = len({_session(finding) for finding in report["findings"]}) > 1
    # Short names for the sessions that examples are shown from.
    names: dict[tuple[str, str], str] = {}
    source_by_session = {
        (str(session.get("transcript") or ""), str(session.get("session_id") or "")): str(session.get("source") or "")
        for session in report.get("sessions") or []
    }

    def place(finding: dict[str, Any]) -> str:
        line = f"line {finding['evidence']['line']}"
        related = [item["line"] for item in finding.get("related_evidence") or () if item.get("line")]
        if related:
            line += f", after line {related[0]}"
        if several:
            line = f"{names.setdefault(_session(finding), f'S{len(names) + 1}')} {line}"
        return line

    order = sorted(groups, key=lambda key: (-Severity.parse(key[0]).rank, -len(groups[key]), key[1]))
    for severity, rule in order:
        findings = groups[severity, rule]
        title = _one_line(_strip_tool_status_suffix(str(findings[0]["title"])))
        times = f" ×{len(findings):,}" if len(findings) > 1 else ""
        label = paint(f"{severity.upper():<10}", _COLORS.get(severity, ""))
        heading = _fit(title + times, width - len(_INDENT))
        if _columns(heading) + len(rule) + 2 <= width - len(_INDENT):
            lines.append(f"{label}{paint(heading, '1')}  {paint(rule, '2')}")
        else:
            lines += [f"{label}{paint(heading, '1')}", _INDENT + paint(rule, "2")]
        examples = findings[: _EXAMPLES.get(severity, 1)]
        for finding in examples:
            where = place(finding)
            evidence = finding["evidence"]
            excerpt = _one_line(evidence.get("excerpt") or "")
            text = _fit(f"{where}: {excerpt}" if excerpt else where, width - len(_INDENT))
            lines.append(_INDENT + text)
            name = str(evidence.get("matched") or "")
            url = REVOCATION_URLS.get(name)
            if url:
                source = evidence.get("source") or source_by_session.get(_session(finding), "")
                agent = agent_label(str(source)) if source else "unknown agent"
                when = _one_line(evidence.get("timestamp") or "time not recorded")
                action = _fit(f"{service_label(name)} key · {agent} · {when}", width - len(_INDENT))
                lines.append(_INDENT + action)
                lines.append(_INDENT + f"Revoke or rotate at {url}")
        if len(findings) > len(examples):
            lines.append(_INDENT + paint(f"and {len(findings) - len(examples):,} more", "2"))
        lines.append("")
    if names:
        for key, name in names.items():
            path, _ = key
            source = source_by_session.get(key, "")
            label = agent_label(source) if source else ""
            prefix = f"{label}  " if label else ""
            lines.append(f"{name} = {prefix}{_one_line(path)}")
        lines.append("")
    lines += ["Leads to check, not proof. See --format md or --format html"]
    return "\n".join(lines) + "\n"
