from __future__ import annotations

import json
import xml.etree.ElementTree as ET
from pathlib import Path

from agent_soc.cli import EXIT_ERROR, EXIT_FINDINGS, EXIT_OK, build_parser, main
from agent_soc.models import Evidence, Finding, Session, Severity, ToolCall
from agent_soc.report import build_report, report_to_junit


def _session(path: str, session_id: str) -> Session:
    return Session(
        source="claude-code",
        path=path,
        session_id=session_id,
        cwd="/tmp/ws",
        started_at="2026-01-01T00:00:00Z",
        ended_at="2026-01-01T00:00:01Z",
        event_count=1,
        tool_calls=[
            ToolCall(
                source="claude-code",
                path=path,
                line=1,
                order=1,
                tool_name="Bash",
                tool_input={"command": "echo hi"},
                session_id=session_id,
            )
        ],
    )


def test_report_to_junit_empty_findings() -> None:
    report = build_report([], [], generated_at="2026-01-01T00:00:00Z")
    text = report_to_junit(report)
    root = ET.fromstring(text)
    assert root.tag == "testsuites"
    assert root.attrib["tests"] == "0"
    assert root.attrib["failures"] == "0"
    suite = root.find("testsuite")
    assert suite is not None
    assert suite.attrib["tests"] == "0"
    assert suite.attrib["failures"] == "0"
    assert suite.attrib["errors"] == "0"
    assert suite.attrib["skipped"] == "0"
    assert suite.attrib["timestamp"] == "2026-01-01T00:00:00Z"
    assert suite.findall("testcase") == []
    assert report_to_junit(report) == text


def test_report_to_junit_multiple_sessions_escaping_and_metadata() -> None:
    sessions = [
        _session("/tmp/project-a/sess-a.jsonl", "sess-a"),
        _session("/tmp/project b/sess-b.jsonl", "sess-b"),
    ]
    findings = [
        Finding(
            rule="DESTRUCTIVE_RM",
            severity=Severity.CRITICAL,
            category="destructive-command",
            title='Deletion <unsafe> & "quoted"',
            description="description",
            evidence=Evidence(
                path="/tmp/project-a/sess-a.jsonl",
                line=7,
                location="tool_input.command",
                tool="Bash",
                session_id="sess-a",
                timestamp="2026-01-01T00:00:07Z",
                excerpt="SECRET_EXCERPT_MARKER rm -rf /",
                matched="SECRET_MATCHED_MARKER",
            ),
            remediation='Run "rm -i" & review <paths>',
        ),
        Finding(
            rule="SUDO_EXECUTION",
            severity=Severity.LOW,
            category="privilege-escalation",
            title="Sudo",
            description="description",
            evidence=Evidence(
                path="/tmp/project b/sess-b.jsonl",
                line=9,
                location="tool_input.command",
                tool="shell_command",
                session_id="sess-b",
                excerpt="SECRET_EXCERPT_MARKER sudo id",
                matched="SECRET_MATCHED_MARKER",
            ),
            remediation="Use least privilege.",
        ),
    ]
    report = build_report(sessions, findings, generated_at="2026-01-02T03:04:05Z")
    text = report_to_junit(report)
    assert text.startswith('<?xml version="1.0" encoding="UTF-8"?>\n')
    assert "&lt;unsafe&gt;" in text and "&amp;" in text and "&quot;" in text
    assert "SECRET_EXCERPT_MARKER" not in text
    assert "SECRET_MATCHED_MARKER" not in text

    root = ET.fromstring(text)
    assert root.attrib["tests"] == "2"
    assert root.attrib["failures"] == "2"
    suite = root.find("testsuite")
    assert suite is not None
    assert suite.attrib["tests"] == "2"
    assert suite.attrib["failures"] == "2"
    props = {
        p.attrib["name"]: p.attrib["value"]
        for p in suite.findall("properties/property")
    }
    assert props["tool"] == "agent-soc"
    assert props["findings"] == "2"
    assert props["by_severity.critical"] == "1"
    assert props["by_severity.low"] == "1"
    assert props["sessions_scanned"] == "2"
    assert props["rules_triggered"] == "DESTRUCTIVE_RM, SUDO_EXECUTION"
    assert props["coverage.sessions"] == "2"

    cases = suite.findall("testcase")
    assert len(cases) == 2
    first, second = cases
    assert first.attrib["file"] == "/tmp/project-a/sess-a.jsonl"
    assert first.attrib["line"] == "7"
    assert "DESTRUCTIVE_RM" in first.attrib["name"]
    assert "destructive-command" in first.attrib["classname"]
    assert first.attrib["line"] == "7"
    failure = first.find("failure")
    assert failure is not None
    assert failure.attrib["type"] == "critical"
    assert "DESTRUCTIVE_RM" in failure.attrib["message"]
    assert 'Deletion <unsafe> & "quoted"' in failure.attrib["message"]
    body = failure.text or ""
    assert "Severity: critical" in body
    assert "Category: destructive-command" in body
    assert "Tool: Bash" in body
    assert "Line: 7" in body
    assert 'Remediation: Run "rm -i" & review <paths>' in body
    assert second.attrib["file"] == "/tmp/project b/sess-b.jsonl"
    assert second.attrib["line"] == "9"
    assert "Tool: shell_command" in (second.find("failure").text or "")
    assert report_to_junit(report) == text


def test_report_to_junit_never_leaks_secret_values() -> None:
    secret = "ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ1234567890"
    url = "https://alice:supersecret-token@example.com/api?token=abc123"
    finding = Finding(
        rule="EXTERNAL_DATA_TRANSFER",
        severity=Severity.HIGH,
        category="exfiltration",
        title=f"leak {secret}",
        description=f"saw {url}",
        evidence=Evidence(
            path=f"/tmp/{secret}/leaky.jsonl",
            line=7,
            location="command",
            tool=f"Bash {secret}",
            session_id=f"sess-{secret}",
            excerpt=f"curl {url} -H 'Authorization: Bearer {secret}'",
            matched=f"{url} {secret}",
        ),
        remediation=f"rotate {secret}",
    )
    report = build_report(
        [_session(f"/tmp/{secret}/leaky.jsonl", f"sess-{secret}")], [finding]
    )
    text = report_to_junit(report)
    assert secret not in text
    assert "supersecret-token" not in text
    ET.fromstring(text)


def test_cli_junit_format_choice() -> None:
    parser = build_parser()
    args = parser.parse_args(
        ["scan", "a.jsonl", "--format", "junit", "--junit", "out.xml"]
    )
    assert args.format == "junit"
    assert args.junit_out == "out.xml"


def test_cli_junit_file_stdout_empty_and_collision(
    clean_fixture: Path, suspicious_fixture: Path, tmp_path: Path, monkeypatch, capsys
) -> None:
    monkeypatch.chdir(tmp_path)

    assert (
        main(["scan", str(suspicious_fixture), "--quiet", "--junit", "out.xml"])
        == EXIT_OK
    )
    text = Path("out.xml").read_text(encoding="utf-8")
    root = ET.fromstring(text)
    assert int(root.attrib["tests"]) > 0
    assert root.attrib["tests"] == root.attrib["failures"]
    assert Path("out.xml").read_text(encoding="utf-8") == text

    assert main(["scan", str(suspicious_fixture), "--format", "junit"]) == EXIT_OK
    out = capsys.readouterr().out
    ET.fromstring(out)
    assert out.startswith('<?xml version="1.0" encoding="UTF-8"?>')

    assert main(["scan", str(clean_fixture), "--format", "junit"]) == EXIT_OK
    clean = ET.fromstring(capsys.readouterr().out)
    assert clean.attrib["tests"] == "0"
    assert clean.attrib["failures"] == "0"

    before = suspicious_fixture.read_bytes()
    assert (
        main(
            [
                "scan",
                str(suspicious_fixture.parent),
                "--quiet",
                "--junit",
                str(suspicious_fixture),
            ]
        )
        == EXIT_ERROR
    )
    assert suspicious_fixture.read_bytes() == before
    assert "private" not in capsys.readouterr().err


def test_cli_junit_quiet_summary_and_fail_on(
    suspicious_fixture: Path, tmp_path: Path, monkeypatch, capsys
) -> None:
    monkeypatch.chdir(tmp_path)

    assert (
        main(["scan", str(suspicious_fixture), "--quiet", "--junit", "quiet.xml"])
        == EXIT_OK
    )
    captured = capsys.readouterr()
    assert captured.out == ""
    ET.fromstring(Path("quiet.xml").read_text(encoding="utf-8"))

    assert (
        main(["scan", str(suspicious_fixture), "--summary", "--junit", "summary.xml"])
        == EXIT_ERROR
    )
    captured = capsys.readouterr()
    assert json.loads(captured.out)["findings"] == 0
    assert not Path("summary.xml").exists()

    assert (
        main(
            ["scan", str(suspicious_fixture), "--format", "junit", "--fail-on", "high"]
        )
        == EXIT_FINDINGS
    )
    out = capsys.readouterr().out
    root = ET.fromstring(out)
    assert int(root.attrib["failures"]) > 0


def test_cli_junit_multiple_sessions(
    make_transcript, tmp_path: Path, monkeypatch, capsys
) -> None:
    monkeypatch.chdir(tmp_path)
    first = make_transcript(
        [{"tool": "Bash", "input": {"command": "rm -rf /"}}], name="one.jsonl"
    )
    second = make_transcript(
        [{"tool": "Bash", "input": {"command": "sudo id"}}], name="two.jsonl"
    )
    assert main(["scan", str(first), str(second), "--format", "junit"]) == EXIT_OK
    root = ET.fromstring(capsys.readouterr().out)
    suite = root.find("testsuite")
    assert suite is not None
    props = {
        p.attrib["name"]: p.attrib["value"]
        for p in suite.findall("properties/property")
    }
    assert props["sessions_scanned"] == "2"
    cases = suite.findall("testcase")
    assert len(cases) == int(root.attrib["tests"])
    files = {case.attrib["file"] for case in cases}
    assert len(files) == 2
    assert all(case.find("failure") is not None for case in cases)
