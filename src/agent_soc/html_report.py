"""Self-contained HTML rendering for agent-soc reports."""

from __future__ import annotations

import html
import json
from typing import Any

from . import __version__
from .models import agent_label
from .report import RULES, _findings_by_rule_rows

_SEVERITY_ORDER = ("critical", "high", "medium", "low", "info")


def _esc(value: object) -> str:
    return html.escape("" if value is None else str(value), quote=True)


def _text(value: object) -> str:
    return _esc(value)


def _severity_badge(severity: str) -> str:
    sev = str(severity).lower()
    cls = sev if sev in _SEVERITY_ORDER else "unknown"
    return f'<span class="badge badge-{_esc(cls)}">{_esc(sev.upper())}</span>'


def _meta_row(label: str, value: object) -> str:
    return f"<tr><th>{_esc(label)}</th><td>{_esc(value)}</td></tr>"


def _render_summary(report: dict[str, Any]) -> str:
    summary = report.get("summary") or {}
    by_severity = summary.get("by_severity") or {}
    by_category = summary.get("by_category") or {}
    coverage = report.get("coverage") or {}
    status = "incomplete" if coverage.get("incomplete") else "complete"
    parts = [
        '<section class="card" id="summary">',
        "<h2>Summary</h2>",
        '<div class="summary-grid">',
        f'<div class="stat"><div class="stat-value">{_esc(summary.get("findings", 0))}</div><div class="stat-label">Findings</div></div>',
        f'<div class="stat"><div class="stat-value">{_esc(summary.get("sessions_scanned", 0))}</div><div class="stat-label">Sessions scanned</div></div>',
        f'<div class="stat"><div class="stat-value">{_esc(summary.get("tool_calls_analyzed", 0))}</div><div class="stat-label">Tool calls analyzed</div></div>',
        f'<div class="stat"><div class="stat-value">{_esc(status)}</div><div class="stat-label">Coverage</div></div>',
        "</div>",
        '<table class="kv"><tbody>',
        _meta_row("Audit coverage", status),
        _meta_row("Skipped files", coverage.get("skipped_files", 0)),
        _meta_row("Sessions without tool calls", coverage.get("sessions_without_tool_calls", 0)),
        _meta_row("Partial records", "yes" if coverage.get("partial_records") else "no"),
    ]
    if "baseline_suppressed" in summary:
        parts.append(_meta_row("Findings suppressed by baseline", summary.get("baseline_suppressed")))
    parts.extend([
        "</tbody></table>",
        '<h3>Category counts</h3>',
        '<table class="data" id="category-counts" data-sortable><thead><tr>'
        '<th scope="col" aria-sort="ascending" data-sort-type="text"><button type="button" class="sort-btn">Category</button></th>'
        '<th scope="col" aria-sort="none" data-sort-type="number"><button type="button" class="sort-btn">Count</button></th>'
        '</tr></thead><tbody>',
    ])
    for cat in sorted(by_category):
        count = by_category[cat]
        parts.append(
            f'<tr><td data-sort-value="{_esc(cat)}">{_esc(cat)}</td>'
            f'<td data-sort-value="{_esc(count)}">{_esc(count)}</td></tr>'
        )
    if not by_category:
        parts.append('<tr><td data-sort-value="" class="muted">No findings</td><td data-sort-value="0">0</td></tr>')
    parts.extend([
        "</tbody></table>",
        '<h3>Severity counts</h3>',
        '<table class="data" id="severity-counts" data-sortable><thead><tr>'
        '<th scope="col" aria-sort="ascending" data-sort-type="severity"><button type="button" class="sort-btn">Severity</button></th>'
        '<th scope="col" aria-sort="none" data-sort-type="number"><button type="button" class="sort-btn">Count</button></th>'
        '</tr></thead><tbody>',
    ])
    for sev in _SEVERITY_ORDER:
        count = by_severity.get(sev, 0)
        parts.append(
            f'<tr><td data-sort-value="{_esc(sev)}">{_severity_badge(sev)}</td>'
            f'<td data-sort-value="{_esc(count)}">{_esc(count)}</td></tr>'
        )
    parts.extend(["</tbody></table>", "</section>"])
    return "\n".join(parts)


def _render_warnings(report: dict[str, Any]) -> str:
    warnings = report.get("warnings") or []
    if not warnings:
        return ""
    items = "".join(f"<li>{_esc(w)}</li>" for w in warnings)
    return (
        '<section class="card" id="warnings"><h2>Warnings</h2>'
        f'<ul class="warnings">{items}</ul></section>'
    )


def _render_sessions(report: dict[str, Any]) -> str:
    sessions = report.get("sessions") or []
    parts = ['<section class="card" id="sessions">', "<h2>Sessions</h2>"]
    if not sessions:
        parts.append("<p class='muted'>No sessions were parsed.</p></section>")
        return "\n".join(parts)
    parts.append(
        '<div class="table-wrap"><table class="data" data-sortable><thead><tr>'
        '<th scope="col" aria-sort="none" data-sort-type="text"><button type="button" class="sort-btn">Transcript</button></th>'
        '<th scope="col" aria-sort="none" data-sort-type="text"><button type="button" class="sort-btn">Source</button></th>'
        '<th scope="col" aria-sort="none" data-sort-type="text"><button type="button" class="sort-btn">Session</button></th>'
        '<th scope="col" aria-sort="none" data-sort-type="number"><button type="button" class="sort-btn">Events</button></th>'
        '<th scope="col" aria-sort="none" data-sort-type="number"><button type="button" class="sort-btn">Tool calls</button></th>'
        "</tr></thead><tbody>"
    )
    for s in sessions:
        events = s.get('events')
        tool_calls = s.get('tool_calls')
        parts.append(
            "<tr>"
            f"<td class='mono'>{_esc(s.get('transcript'))}</td>"
            f"<td>{_esc(s.get('source'))}</td>"
            f"<td class='mono'>{_esc(s.get('session_id') or '-')}</td>"
            f'<td data-sort-value="{_esc(events)}">{_esc(events)}</td>'
            f'<td data-sort-value="{_esc(tool_calls)}">{_esc(tool_calls)}</td>'
            "</tr>"
        )
    parts.extend(["</tbody></table></div>", "</section>"])
    return "\n".join(parts)


def _render_findings_by_rule(report: dict[str, Any]) -> str:
    findings = report.get("findings") or []
    if not findings:
        return ""
    rows = _findings_by_rule_rows(findings)
    parts = [
        '<section class="card" id="findings-by-rule">', "<h2>Findings by rule</h2>",
        '<div class="table-wrap"><table class="data" data-sortable><thead><tr>'
        '<th scope="col" aria-sort="ascending" data-sort-type="severity"><button type="button" class="sort-btn">Severity</button></th>'
        '<th scope="col" aria-sort="none" data-sort-type="text"><button type="button" class="sort-btn">Rule</button></th>'
        '<th scope="col" aria-sort="none" data-sort-type="text"><button type="button" class="sort-btn">Title</button></th>'
        '<th scope="col" aria-sort="none" data-sort-type="number"><button type="button" class="sort-btn">Count</button></th>'
        '<th scope="col" aria-sort="none" data-sort-type="text"><button type="button" class="sort-btn">First evidence</button></th>'
        "</tr></thead><tbody>",
    ]
    for row in rows:
        severity = str(row.get('severity', ''))
        count = row.get('count')
        parts.append(
            "<tr>"
            f'<td data-sort-value="{_esc(severity)}">{_severity_badge(severity)}</td>'
            f"<td class='mono'>{_esc(row.get('rule'))}</td>"
            f"<td>{_esc(row.get('title'))}</td>"
            f'<td data-sort-value="{_esc(count)}">{_esc(count)}</td>'
            f"<td class='mono'>{_esc(row.get('first_evidence'))}</td>"
            "</tr>"
        )
    parts.extend(["</tbody></table></div>", "</section>"])
    return "\n".join(parts)


def _evidence_location(ev: dict[str, Any]) -> str:
    loc = f"{ev.get('transcript', '')}:{ev.get('line', '')}"
    detail = ev.get("location") or ""
    tool = ev.get("tool")
    extra = detail
    if tool:
        extra = f"{detail}, tool {tool}" if detail else f"tool {tool}"
    if extra:
        return f"{loc} ({extra})"
    return loc


def _render_findings(report: dict[str, Any]) -> str:
    findings = report.get("findings") or []
    parts = ['<section class="card" id="findings">', "<h2>Findings</h2>"]
    if not findings:
        parts.append(
            "<p class='muted'>No findings matched the current rule set. "
            "This does not prove the session was safe; see Limitations.</p>"
        )
        parts.append("</section>")
        return "\n".join(parts)

    parts.append(
        '<div class="filters" aria-label="Finding filters">'
        '<label>Filter <input id="finding-filter" type="search" placeholder="Filter by text" '
        'autocomplete="off"></label>'
        '<label>Severity '
        + "".join(
            f'<input type="checkbox" class="sev-filter" id="sev-{s}" value="{s}"'
            f'{" checked" if s == "all" else ""}'
            f'{" aria-checked true" if s == "all" else ""}'
            f'><label for="sev-{s}">{s.upper()}</label>'
            for s in ["all"] + list(_SEVERITY_ORDER)
        )
        + '</label>'
        '<span class="muted" id="filter-status" aria-live="polite"></span>'
        "</div>"
    )

    parts.append('<div id="findings-list">')
    for f in findings:
        ev = f.get("evidence") or {}
        severity = str(f.get("severity", ""))
        rule = str(f.get("rule", ""))
        title = str(f.get("title", ""))
        fid = str(f.get("id", ""))
        category = str(f.get("category", ""))
        confidence = str(f.get("confidence", ""))
        location = _evidence_location(ev)
        source = ev.get("source")
        agent = agent_label(str(source)) if source else ""
        matched = ev.get("matched")
        excerpt = ev.get("excerpt")
        timestamp = ev.get("timestamp")
        session_id = ev.get("session_id")
        description = str(f.get("description", ""))
        remediation = f.get("remediation")
        related = f.get("related_evidence") or []
        # data attributes for JS filter; values are escaped.
        search_blob = " ".join(
            str(x) for x in [fid, severity, rule, title, category, confidence, location, agent, matched or "", excerpt or "", description, remediation or "", session_id or ""]
        ).lower()
        parts.append(
            f'<article class="finding" data-severity="{_esc(severity.lower())}" data-search="{_esc(search_blob)}">'
        )
        parts.append('<div class="finding-header">')
        parts.append(_severity_badge(severity))
        parts.append(f'<span class="finding-id mono">{_esc(fid)}</span>')
        parts.append(f'<span class="finding-rule mono">{_esc(rule)}</span>')
        parts.append(f'<span class="finding-title">{_esc(title)}</span>')
        parts.append("</div>")
        parts.append('<table class="kv"><tbody>')
        parts.append(_meta_row("Category", category))
        parts.append(_meta_row("Confidence", confidence))
        parts.append(_meta_row("Evidence location", location))
        if agent:
            parts.append(_meta_row("Agent", agent))
        if timestamp:
            parts.append(_meta_row("Transcript timestamp", timestamp))
        if session_id:
            parts.append(_meta_row("Session ID", session_id))
        if matched:
            parts.append(_meta_row("Match", matched))
        parts.append("</tbody></table>")
        parts.append(f"<p class='description'>{_esc(description)}</p>")
        if excerpt:
            parts.append(f"<pre class='excerpt'><code>{_esc(excerpt)}</code></pre>")
        if related:
            parts.append("<details class='related'><summary>Related evidence</summary><ul>")
            for rel in related:
                rel_loc = f"{rel.get('transcript', '')}:{rel.get('line', '')} ({rel.get('location', '')})"
                rel_matched = rel.get("matched", "-")
                rel_excerpt = rel.get("excerpt", "")
                parts.append(
                    "<li>"
                    f"<div class='mono'>{_esc(rel_loc)}</div>"
                    f"<div>Matched: <span class='mono'>{_esc(rel_matched)}</span></div>"
                    f"<pre class='excerpt'><code>{_esc(rel_excerpt)}</code></pre>"
                    "</li>"
                )
            parts.append("</ul></details>")
        if remediation:
            parts.append(f"<div class='remediation'><strong>Remediation:</strong> {_esc(remediation)}</div>")
        parts.append("</article>")
    parts.append("</div>")
    parts.append('<p id="no-filter-matches" class="muted" hidden>No findings match the current filter.</p>')
    parts.append("</section>")
    return "\n".join(parts)


def _render_limitations(report: dict[str, Any]) -> str:
    limitations = report.get("limitations") or []
    items = "".join(f"<li>{_esc(item)}</li>" for item in limitations)
    return (
        '<section class="card" id="limitations"><h2>Limitations</h2>'
        f"<ul>{items}</ul></section>"
    )


def _render_rule_catalog() -> str:
    parts = [
        '<section class="card" id="rule-catalog">', "<h2>Rule catalog</h2>",
        '<div class="table-wrap"><table class="data" data-sortable><thead><tr>'
        '<th scope="col" aria-sort="none" data-sort-type="text"><button type="button" class="sort-btn">Rule</button></th>'
        '<th scope="col" aria-sort="none" data-sort-type="text"><button type="button" class="sort-btn">Category</button></th>'
        '<th scope="col" aria-sort="none" data-sort-type="severity"><button type="button" class="sort-btn">Default severity</button></th>'
        '<th scope="col" aria-sort="none" data-sort-type="text"><button type="button" class="sort-btn">What it detects</button></th>'
        "</tr></thead><tbody>",
    ]
    for rule in RULES:
        sev = rule.default_severity.value
        parts.append(
            "<tr>"
            f"<td class='mono'>{_esc(rule.id)}</td>"
            f"<td>{_esc(rule.category)}</td>"
            f'<td data-sort-value="{_esc(sev)}">{_severity_badge(sev)}</td>'
            f"<td>{_esc(rule.description)}</td>"
            "</tr>"
        )
    parts.extend(["</tbody></table></div>", "</section>"])
    return "\n".join(parts)


def _render_meta_footer(report: dict[str, Any]) -> str:
    """Render the report meta footer: when it was generated, by which package, with how many rules.

    Values come from the report payload (``generated_at``, ``tool.version``,
    ``schema_version``) and from the built-in rule constant, so the footer can
    never disagree with the data above it.
    """
    tool = report.get("tool") or {}
    name = str(tool.get("name") or "agent-soc")
    version = str(tool.get("version") or __version__)
    generated_at = str(report.get("generated_at") or "-")
    schema_version = str(report.get("schema_version") or "-")
    rule_count = len(RULES)
    return "\n".join(
        [
            '<footer class="report-footer" id="report-footer">',
            f"<p class='meta'>Generated {_esc(generated_at)} &middot; {_esc(name)} {_esc(version)} "
            f"&middot; {rule_count} built-in rules &middot; schema {_esc(schema_version)}</p>",
            "<p class='muted'>Self-contained HTML: print it or save it as PDF from your browser. "
            "Filters and copy/download buttons are not printed.</p>",
            "</footer>",
        ]
    )


_SUMMARY_TOP_FINDINGS = 10


def _summary_markdown(report: dict[str, Any]) -> str:
    """Build a Markdown summary of the scan (target, timestamp, severity counts, top findings)."""
    tool = report.get("tool") or {}
    target = str(tool.get("name") or "agent-soc")
    stamp = str(report.get("generated_at") or "")
    summary = report.get("summary") or {}
    by_severity = summary.get("by_severity") or {}
    by_category = summary.get("by_category") or {}
    lines = [f"# {target} scan summary", "", f"Target: {target}", f"Timestamp: {stamp}"]
    lines.extend(["", "## Category counts"])
    if by_category:
        for cat in sorted(by_category):
            lines.append(f"- {cat}: {by_category[cat]}")
    else:
        lines.append("- none: 0")
    lines.extend(["", "## Severity counts"])
    for sev in _SEVERITY_ORDER:
        lines.append(f"- {sev}: {by_severity.get(sev, 0)}")
    lines.extend(["", "## Top findings"])
    for f in (report.get("findings") or [])[:_SUMMARY_TOP_FINDINGS]:
        rule = str(f.get("rule") or "-")
        title = str(f.get("title") or "-")
        severity = str(f.get("severity") or "-")
        recommendation = str(f.get("remediation") or "-")
        lines.append(f"- {rule} | {title} | {severity} | {recommendation}")
    return "\n".join(lines)


def _report_json_data(report: dict[str, Any]) -> str:
    """Serialize the report for embedding in a JSON data block.

    Escape ``<``, ``>`` and ``&`` as ``\\uXXXX`` so report content cannot
    break out of the enclosing ``<script type="application/json">`` element
    (e.g. via a literal ``</script>`` in a finding). JSON parsers decode
    these escapes back to the original characters.
    """
    payload = json.dumps(report, ensure_ascii=False, indent=2, sort_keys=True, default=str)
    return (
        payload.replace("<", "\\u003c")
        .replace(">", "\\u003e")
        .replace("&", "\\u0026")
        .replace("\u2028", "\\u2028")
        .replace("\u2029", "\\u2029")
    )


def _render_report_actions(report: dict[str, Any]) -> str:
    """Render the copy/download buttons plus their hidden data sources."""
    markdown = _summary_markdown(report)
    buttons = (
        '<div class="copy-bar">'
        '<button id="copy-summary-btn" type="button" class="copy-btn">Copy summary</button>'
        '<button id="download-json-btn" type="button" class="copy-btn">Download JSON</button>'
        "</div>"
    )
    source = f'<pre id="copy-summary-source" class="muted" hidden>{_esc(markdown)}</pre>'
    data = f'<script type="application/json" id="report-json-data">{_report_json_data(report)}</script>'
    return "\n".join([buttons, source, data])


_CSS = """
:root {
  color-scheme: light dark;
  --bg: #f6f8fa; --fg: #1f2328; --muted: #656d76; --card: #ffffff; --border: #d0d7de;
  --code-bg: #f6f8fa; --link: #0969da; --accent: #8250df;
  --critical: #cf222e; --high: #bc4c00; --medium: #9a6700; --low: #0969da; --info: #656d76;
  --badge-fg: #ffffff;
}
@media (prefers-color-scheme: dark) {
  :root {
    --bg: #0d1117; --fg: #e6edf3; --muted: #8b949e; --card: #161b22; --border: #30363d;
    --code-bg: #0d1117; --link: #58a6ff; --accent: #a371f7;
    --critical: #f85149; --high: #db6d28; --medium: #d29922; --low: #58a6ff; --info: #8b949e;
  }
}
* { box-sizing: border-box; }
body { margin: 0; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Helvetica, Arial, sans-serif; line-height: 1.5; background: var(--bg); color: var(--fg); }
main { max-width: 1200px; margin: 0 auto; padding: 24px 16px 48px; }
h1, h2, h3 { line-height: 1.25; }
h1 { margin: 0 0 8px; font-size: 1.8rem; }
h2 { margin: 0 0 12px; font-size: 1.25rem; }
h3 { margin: 16px 0 8px; font-size: 1rem; }
p { margin: 8px 0; }
.muted { color: var(--muted); }
.mono { font-family: ui-monospace, SFMono-Regular, SFMono-Regular, Menlo, Consolas, monospace; font-size: 0.92em; word-break: break-word; }
header { margin-bottom: 20px; }
.meta { color: var(--muted); margin: 4px 0; }
.notice { border-left: 4px solid var(--accent); padding: 8px 12px; background: var(--card); border-radius: 4px; }
.card { background: var(--card); border: 1px solid var(--border); border-radius: 8px; padding: 16px; margin: 16px 0; }
.summary-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(140px, 1fr)); gap: 12px; margin: 12px 0 16px; }
.stat { border: 1px solid var(--border); border-radius: 8px; padding: 12px; text-align: center; }
.stat-value { font-size: 1.5rem; font-weight: 700; }
.stat-label { color: var(--muted); font-size: 0.9rem; }
.table-wrap { overflow-x: auto; }
table { border-collapse: collapse; width: 100%; }
th, td { border: 1px solid var(--border); padding: 8px 10px; vertical-align: top; text-align: left; }
th { background: var(--bg); }
.kv th { width: 220px; }
.data th, .data td { font-size: 0.94rem; }
.sort-btn { all: unset; cursor: pointer; display: inline-flex; align-items: center; gap: 4px; font: inherit; color: inherit; width: 100%; }
.sort-btn::after { content: "⇅"; font-size: 0.75em; color: var(--muted); }
th[aria-sort="ascending"] .sort-btn::after { content: "▲"; color: var(--fg); }
th[aria-sort="descending"] .sort-btn::after { content: "▼"; color: var(--fg); }
.sort-btn:hover { text-decoration: underline; }
.sort-btn:focus-visible { outline: 2px solid var(--link); outline-offset: 2px; border-radius: 2px; }
.badge { display: inline-block; padding: 2px 8px; border-radius: 999px; font-size: 0.78rem; font-weight: 700; color: var(--badge-fg); background: var(--info); }
.badge-critical { background: var(--critical); }
.badge-high { background: var(--high); }
.badge-medium { background: var(--medium); color: #1f2328; }
.badge-low { background: var(--low); }
.badge-info { background: var(--info); }
.badge-unknown { background: var(--info); }
.filters { display: flex; flex-wrap: wrap; gap: 12px; align-items: end; margin: 8px 0 16px; }
.filters label { display: flex; flex-direction: column; gap: 4px; font-size: 0.9rem; color: var(--muted); }
.filters input, .filters select { padding: 8px; border: 1px solid var(--border); border-radius: 6px; background: var(--bg); color: var(--fg); min-width: 220px; }
.finding { border-top: 1px solid var(--border); padding: 16px 0; }
.finding:first-of-type { border-top: 0; padding-top: 0; }
.finding-header { display: flex; flex-wrap: wrap; gap: 8px; align-items: center; margin-bottom: 8px; }
.finding-id, .finding-rule { color: var(--muted); }
.finding-title { font-weight: 600; }
.excerpt { background: var(--code-bg); border: 1px solid var(--border); border-radius: 6px; padding: 12px; overflow-x: auto; white-space: pre-wrap; word-break: break-word; }
pre { margin: 8px 0; }
code { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; }
.remediation { margin-top: 8px; padding: 10px 12px; border-left: 4px solid var(--link); background: var(--bg); border-radius: 4px; }
.warnings li { margin: 6px 0; }
.related ul { margin: 8px 0; padding-left: 20px; }
.related li { margin: 10px 0; }
#no-filter-matches { margin-top: 12px; }
.copy-bar { margin: 0 0 16px; display: flex; flex-wrap: wrap; gap: 8px; }
.copy-btn { padding: 6px 14px; border: 1px solid var(--border); border-radius: 6px; background: var(--card); color: var(--fg); cursor: pointer; font: inherit; }
.copy-btn:hover { border-color: var(--link); }
.copy-btn:focus-visible { outline: 2px solid var(--link); outline-offset: 1px; }
.report-footer { margin-top: 24px; padding-top: 12px; border-top: 1px solid var(--border); font-size: 0.9rem; }
.report-footer p { margin: 4px 0; }
@media (max-width: 700px) {
  .kv th { width: 120px; }
  .filters input, .filters select { min-width: 0; width: 100%; }
  .filters label { width: 100%; }
}
@media print {
  @page { margin: 15mm; }
  /* Paper is always light, whatever the OS color scheme says. */
  :root {
    color-scheme: light;
    --bg: #ffffff; --fg: #000000; --muted: #3c4043; --card: #ffffff; --border: #6e7781;
    --code-bg: #ffffff; --link: #0b3d91; --accent: #5a32a1;
    --critical: #a40e26; --high: #8a4b00; --medium: #7a5c00; --low: #0b3d91; --info: #3c4043;
    --badge-fg: #ffffff;
  }
  /* Backgrounds, badges and borders must survive the print engine. */
  * { -webkit-print-color-adjust: exact; print-color-adjust: exact; }
  body { background: #ffffff; color: #000000; }
  main { max-width: none; margin: 0; padding: 0; }
  header { break-after: avoid; page-break-after: avoid; }
  /* Interactive controls are screen-only. */
  .copy-bar, .filters, .copy-btn, button, #copy-summary-source, #report-json-data,
  #no-filter-matches, #filter-status { display: none !important; }
  /* Tables break between rows, never inside one, and repeat their header. */
  .table-wrap { overflow: visible; }
  table { break-inside: auto; page-break-inside: auto; }
  thead { display: table-header-group; }
  tfoot { display: table-footer-group; }
  tr, .finding, .stat, .summary-grid, .excerpt, .notice, .remediation, .kv, details, .report-footer {
    break-inside: avoid; page-break-inside: avoid;
  }
  /* Sections stay whole; headings never end a page alone. */
  .card { break-inside: avoid; page-break-inside: avoid; }
  h1, h2, h3 { break-after: avoid; page-break-after: avoid; }
  th { background: #eef1f4; }
  .excerpt { white-space: pre-wrap; overflow: visible; word-break: break-word; }
  .badge-medium { color: #ffffff; }
  /* Links keep their target next to their text and stay legible in grayscale. */
  a { color: #000000; text-decoration: underline; }
  a[href^="http"]::after, a[href^="https"]::after, a[href^="ftp"]::after, a[href^="mailto"]::after {
    content: " (" attr(href) ")";
    font-size: 0.8em;
    color: #3c4043;
    word-break: break-all;
  }
  a[href^="#"]::after, a[href^="javascript:"]::after { content: ""; }
}
"""

_JS = """
(function () {
  var input = document.getElementById('finding-filter');
  var list = document.getElementById('findings-list');
  if (!input || !list) return;
  var items = Array.prototype.slice.call(list.querySelectorAll('.finding'));
  var status = document.getElementById('filter-status');
  var empty = document.getElementById('no-filter-matches');
  function apply() {
    var q = (input.value || '').toLowerCase().trim();
    // Determine selected severity values from checkboxes
    var selectedSeverities = [];
    document.querySelectorAll('.sev-filter:checked').forEach(function (el) {
      selectedSeverities.push(el.value.toLowerCase());
    });
    // If "All" is checked (value "all") or no checkboxes are checked, show all severities
    var showAll = (selectedSeverities.length === 0) || (selectedSeverities.includes('all'.toLowerCase()));
    var shown = 0;
    items.forEach(function (el) {
      var hay = el.getAttribute('data-search') || '';
      var itemSev = (el.getAttribute('data-severity') || '').toLowerCase();
      var sevOk = showAll || selectedSeverities.includes(itemSev);
      var ok = (!q || hay.indexOf(q) !== -1) && sevOk;
      el.hidden = !ok;
      if (ok) shown += 1;
    });
    if (status) status.textContent = items.length ? ('Showing ' + shown + ' of ' + items.length + ' findings') : '';
    if (empty) empty.hidden = !(items.length && shown === 0);
  }
  input.addEventListener('input', apply);
  // Update "All" checkbox state when individual checkboxes change
  document.querySelectorAll('.sev-filter').forEach(function (el) {
    el.addEventListener('change', function () {
      // If "All" is unchecked, ensure at least one individual severity is selected
      var allChecked = document.getElementById('sev-all').checked;
      var anyIndividualChecked = false;
      document.querySelectorAll('.sev-filter:not(#sev-all):checked').forEach(function (e) {
        anyIndividualChecked = true;
      });
      if (!allChecked && !anyIndividualChecked) {
        // Re-check "All" if no individual severity is selected
        this.checked = true;
      }
    });
  });
  apply();
}());

(function () {
  var btn = document.getElementById('copy-summary-btn');
  var source = document.getElementById('copy-summary-source');
  if (!btn || !source) return;
  var defaultLabel = 'Copy summary';
  function show(label) {
    btn.textContent = label;
    window.setTimeout(function () { btn.textContent = defaultLabel; }, 1500);
  }
  function copyViaExec() {
    var text = source.textContent || '';
    var area = document.createElement('textarea');
    area.value = text;
    area.setAttribute('readonly', '');
    area.style.position = 'fixed';
    area.style.opacity = '0';
    document.body.appendChild(area);
    area.select();
    var ok = false;
    try { ok = document.execCommand('copy'); } catch (e) { ok = false; }
    document.body.removeChild(area);
    show(ok ? 'Copied!' : 'Copy failed');
  }
  function copy() {
    var text = source.textContent || '';
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(text).then(function () {
        show('Copied!');
      }).catch(function () {
        copyViaExec();
      });
    } else {
      copyViaExec();
    }
  }
  btn.addEventListener('click', copy);
}());

(function () {
  var btn = document.getElementById('download-json-btn');
  var source = document.getElementById('report-json-data');
  if (!btn || !source) return;
  btn.addEventListener('click', function () {
    var blob = new Blob([source.textContent || '{}'], { type: 'application/json' });
    var url = URL.createObjectURL(blob);
    var a = document.createElement('a');
    a.href = url;
    a.download = 'agent-soc-report.json';
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    window.setTimeout(function () { URL.revokeObjectURL(url); }, 0);
  });
}());

(function () {
  // Closed details blocks print as a bare summary; open them for paper.
  function expand() {
    document.querySelectorAll('details').forEach(function (el) { el.open = true; });
  }
  if (window.matchMedia && window.matchMedia('print').addEventListener) {
    window.matchMedia('print').addEventListener('change', function (e) { if (e.matches) expand(); });
  }
  window.addEventListener('beforeprint', expand);
}());

(function () {
  var severityRank = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
  function cellValue(cell) {
    var explicit = cell.getAttribute('data-sort-value');
    return (explicit !== null ? explicit : cell.textContent || '').trim();
  }
  function compare(a, b, type, dir) {
    var av = cellValue(a), bv = cellValue(b);
    var cmp = 0;
    if (type === 'number') {
      var an = Number(av.replace(/,/g, ''));
      var bn = Number(bv.replace(/,/g, ''));
      var aBad = isNaN(an), bBad = isNaN(bn);
      if (aBad && bBad) cmp = 0;
      else if (aBad) cmp = 1;
      else if (bBad) cmp = -1;
      else cmp = an - bn;
    } else if (type === 'severity') {
      var ar = severityRank.hasOwnProperty(av.toLowerCase()) ? severityRank[av.toLowerCase()] : 99;
      var br = severityRank.hasOwnProperty(bv.toLowerCase()) ? severityRank[bv.toLowerCase()] : 99;
      cmp = ar - br;
    } else {
      cmp = av.localeCompare(bv, undefined, { numeric: true, sensitivity: 'base' });
    }
    if (cmp === 0) cmp = a._origIndex - b._origIndex;
    return dir === 'ascending' ? cmp : -cmp;
  }
  Array.prototype.forEach.call(document.querySelectorAll('table[data-sortable]'), function (table) {
    var tbody = table.tBodies[0];
    if (!tbody) return;
    var headers = Array.prototype.slice.call(table.querySelectorAll('thead th[data-sort-type]'));
    headers.forEach(function (th, colIndex) {
      var btn = th.querySelector('button.sort-btn');
      if (!btn) return;
      btn.addEventListener('click', function () {
        var current = th.getAttribute('aria-sort');
        var type = th.getAttribute('data-sort-type') || 'text';
        var defaultDir = type === 'number' ? 'descending' : 'ascending';
        var next = current === 'none' ? defaultDir : (current === 'ascending' ? 'descending' : 'ascending');
        headers.forEach(function (other) { other.setAttribute('aria-sort', 'none'); });
        th.setAttribute('aria-sort', next);
        var rows = Array.prototype.slice.call(tbody.rows);
        rows.forEach(function (row, i) {
          if (row._origIndex === undefined) row._origIndex = i;
        });
        var cellIndex = Array.prototype.indexOf.call(th.parentNode.cells, th);
        rows.sort(function (ra, rb) {
          var a = ra.cells[cellIndex];
          var b = rb.cells[cellIndex];
          if (!a && !b) return 0;
          if (!a) return 1;
          if (!b) return -1;
          return compare(a, b, type, next);
        });
        rows.forEach(function (row) { tbody.appendChild(row); });
      });
    });
  });
}());
"""


def report_to_html(report: dict[str, Any]) -> str:
    """Render a report dict as a self-contained HTML document."""
    tool = report.get("tool") or {}
    name = str(tool.get("name") or "agent-soc")
    version = str(tool.get("version") or "")
    generated_at = str(report.get("generated_at") or "")
    schema_version = str(report.get("schema_version") or "")
    title = f"{name} scan report"

    parts = [
        "<!doctype html>",
        '<html lang="en">',
        "<head>",
        '<meta charset="utf-8">',
        '<meta name="viewport" content="width=device-width, initial-scale=1">',
        '<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; script-src \'unsafe-inline\'; style-src \'unsafe-inline\'; base-uri \'none\'; form-action \'none\'">',
        f"<title>{_esc(title)}</title>",
        f"<style>{_CSS}</style>",
        "</head>",
        "<body>",
        "<main>",
        "<header>",
        f"<h1>{_esc(name)} session audit report</h1>",
        f"<p class='meta'>Generated {_esc(generated_at)} &middot; {_esc(name)} {_esc(version)} &middot; schema {_esc(schema_version)}</p>",
        "<p class='notice'>Local-only audit of recorded agent transcripts. Excerpts are masked; findings are evidence indicators, not proof of compromise.</p>",
        "</header>",
        _render_report_actions(report),
        _render_summary(report),
        _render_warnings(report),
        _render_findings_by_rule(report),
        _render_findings(report),
        _render_sessions(report),
        _render_limitations(report),
        _render_rule_catalog(),
        _render_meta_footer(report),
        "</main>",
        f"<script>{_JS}</script>",
        "</body>",
        "</html>",
    ]
    # Deterministic join; no timestamps added.
    return "\n".join(part for part in parts if part) + "\n"
