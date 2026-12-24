from agent_soc.engine import analyze
from agent_soc.report import build_report, report_to_json, report_to_markdown


def test_secret_in_transcript_name_and_warning_is_masked(make_transcript):
    token = "ghp_" + "Q" * 36
    path = make_transcript(
        [{"tool": "Bash", "input": {"command": "git reset --hard"}}],
        name=f"session-{token}.jsonl",
    )
    sessions, findings, _ = analyze([path])
    assert findings
    report = build_report(sessions, findings, warnings=[f"Skipped {path}: password=SyntheticOnly42"])
    for rendered in (report_to_json(report), report_to_markdown(report)):
        assert token not in rendered
        assert "SyntheticOnly42" not in rendered
        assert ".jsonl" in rendered
    assert token in sessions[0].path
    assert token in findings[0].evidence.path


def test_report_masks_related_metadata_without_changing_inputs(suspicious_fixture):
    sessions, findings, _ = analyze([suspicious_fixture])
    token = "ghp_" + "R" * 36
    sessions[0].session_id = token
    sessions[0].cwd = "/project/" + token
    finding = next(f for f in findings if f.related)
    finding.related[0].tool_use_id = token
    finding.evidence.session_id = token
    finding.description = "Write to /project/" + token
    long_warning = "  unchanged  " * 40
    report = build_report(sessions, findings, warnings=[long_warning])
    assert token not in report_to_json(report)
    assert token not in report_to_markdown(report)
    assert report["warnings"] == [long_warning]
    assert sessions[0].session_id == finding.related[0].tool_use_id == token
