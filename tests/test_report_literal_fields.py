from agent_soc.engine import analyze
from agent_soc.report import build_report, report_to_markdown


def test_untrusted_warning_timestamp_and_description_are_literal(suspicious_fixture):
    sessions, findings, _ = analyze([suspicious_fixture])
    image = "![remote](https://assets.invalid/pixel)"
    html = '<img src="https://assets.invalid/pixel">'
    report = build_report(sessions, findings, warnings=[image, html])
    report["findings"][0]["evidence"]["timestamp"] = image
    report["findings"][0]["description"] = "Write to " + html + " " + image
    rendered = report_to_markdown(report)
    assert image not in rendered and html not in rendered
    assert rendered.count(r"!\[remote\](https://assets.invalid/pixel)") == 3
    assert rendered.count(r"\<img src=") == 2
    assert report["warnings"] == [image, html]


def test_table_code_spans_keep_pipes_inside_their_cell(suspicious_fixture):
    sessions, findings, _ = analyze([suspicious_fixture])
    report = build_report(sessions, findings)
    report["sessions"][0].update(transcript="log|1", session_id="id|two`parts")
    rendered = report_to_markdown(report)
    row = next(line for line in rendered.splitlines() if line.startswith("| `log"))
    assert r"`log\|1`" in row
    assert r"``id\|two`parts``" in row


def test_code_spans_preserve_boundary_spaces_in_session_labels(suspicious_fixture):
    sessions, findings, _ = analyze([suspicious_fixture])
    report = build_report(sessions, findings)
    label = " a|b`c\nd "
    report["sessions"][0]["session_id"] = label
    report["findings"][0]["evidence"]["session_id"] = label

    rendered = report_to_markdown(report)
    assert r"| ``  a\|b`c d  `` |" in rendered
    assert "- **Session ID:** ``  a|b`c d  ``" in rendered

    report["sessions"][0]["session_id"] = "   "
    assert "| `   ` |" in report_to_markdown(report)
