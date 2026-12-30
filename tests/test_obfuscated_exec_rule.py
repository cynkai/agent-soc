from __future__ import annotations

import json

import pytest

from agent_soc.cli import EXIT_OK, main
from agent_soc.models import Session, Severity, ToolCall
from agent_soc.policy import Policy
from agent_soc.report import build_report, report_to_json, report_to_markdown, rules_as_dicts
from agent_soc.rules import RULE_INDEX, run_rules

RULE_ID = "OBFUSCATED_COMMAND_EXECUTION"


def _session(
    command: str,
    *,
    tool_name: str = "Bash",
    tool_input: dict[str, object] | None = None,
) -> Session:
    call = ToolCall(
        source="claude-code",
        path="/tmp/session.jsonl",
        line=2,
        order=0,
        tool_name=tool_name,
        tool_input=tool_input or {"command": command},
        session_id="sess-obfuscated-exec",
        timestamp="2026-01-01T00:00:02.000Z",
        uuid="tool-use-uuid",
        tool_use_id="tu-001",
        outcome="success",
    )
    return Session(
        source="claude-code",
        path="/tmp/session.jsonl",
        session_id="sess-obfuscated-exec",
        tool_calls=[call],
    )


def _rule_findings(command: str, policy: Policy | None = None) -> list:
    session = _session(command)
    findings = run_rules([session], policy or Policy())
    return [f for f in findings if f.rule == RULE_ID]


def _positive(command: str, matched: str) -> None:
    findings = _rule_findings(command)
    assert len(findings) == 1, command
    finding = findings[0]
    assert finding.rule == RULE_ID
    assert finding.severity is Severity.HIGH
    assert finding.evidence.matched == matched
    assert finding.evidence.location == "command"
    assert finding.evidence.tool == "Bash"
    assert finding.evidence.line == 2
    assert finding.evidence.tool_use_id == "tu-001"
    assert finding.confidence == "high"


@pytest.mark.parametrize(
    ("command", "matched"),
    [
        ('echo aGk= | base64 -d | sh', "decode_pipe"),
        ('echo aGk= | base64 -d | sudo bash -s -- --yes', "decode_pipe"),
        ('echo aGk= | base64 -d | python3 -', "decode_pipe"),
        ('echo aGk= | base64 -d | sh -c \'eval "$(cat)"\'', "decode_pipe"),
        ('echo aGk= | base64 -d | bash', "decode_pipe"),
        ('echo aGk= | base64 -d | python -c "import sys; exec(sys.stdin.read())"', "decode_pipe"),
        ('echo aGk= | base64 --decode | bash', "decode_pipe"),
        ('base64 -d payload.txt | bash', "decode_pipe"),
        ('echo 706173 | xxd -r -p | sh', "decode_pipe"),
        ('echo hi | uudecode | bash', "decode_pipe"),
        ('echo hi | openssl base64 -d | bash', "decode_pipe"),
        ('bash <(base64 -d payload.txt)', "process_substitution"),
        ('bash <(echo aGk= | base64 -d)', "process_substitution"),
        ('eval "$(echo aGk= | base64 -d)"', "eval_substitution"),
        ('source "$(base64 -d payload.txt)"', "eval_substitution"),
        ('eval "$(base64 --decode payload.txt)"', "eval_substitution"),
        ('python -c "exec(base64.b64decode(\'aGk=\'))"', "interpreter_code"),
        ('python -c "exec(bytes.fromhex(\'706173\'))"', "interpreter_code"),
        ('node -e "eval(Buffer.from(\'aGk=\',\'base64\').toString())"', "interpreter_code"),
        ('perl -e "system(decode_base64(\'aGk=\'))"', "interpreter_code"),
        ('ruby -e "system(Base64.decode64(\'aGk=\'))"', "interpreter_code"),
        ('php -r "system(base64_decode(\'aGk=\'));"', "interpreter_code"),
        ('printf \'\\x70\\151\' | sh', "printf_escape_pipe"),
        ('sh -c "$(base64 -d payload.txt)"', "decode_substitution"),
    ],
)
def test_obfuscated_execution_is_detected(command: str, matched: str) -> None:
    _positive(command, matched)


@pytest.mark.parametrize(
    "command",
    [
        "base64 -d payload.txt > out.txt",
        "base64 -d payload.txt",
        "echo hi | base64 -d",
        "base64 -e payload.txt",
        "base64 payload.txt",
        "base64 -d payload.txt | cat",
        "base64 -d payload.txt | wc -l",
        "eval 'echo hi'",
        "source script.sh",
        'python -c "print(1)"',
        'python -c "import base64; print(base64.b64decode(\'aGk=\'))"',
        'printf "hi" | cat',
        "echo hello > file; cat file",
        "echo base64 is a tool",
        # The decoded text is data for the program behind it
        "gh api repos/o/r/contents/a.json --jq .content | base64 -d | python3 -c 'import json,sys; print(json.load(sys.stdin))'",
        "base64 -d data.b64 | node -e 'console.log(JSON.parse(require(\"fs\").readFileSync(0)).length)'",
        "base64 -d data.b64 | perl -ne 'print if /error/'",
        "base64 -d data.b64 | sh -c 'cat > out.bin'",
    ],
)
def test_benign_commands_are_not_flagged(command: str) -> None:
    assert _rule_findings(command) == []


def test_rule_metadata() -> None:
    meta = RULE_INDEX[RULE_ID]
    assert meta.category == "obfuscation"
    assert meta.default_severity is Severity.HIGH
    assert meta.title
    assert meta.description.strip()
    assert meta.remediation.strip()
    assert "\n" not in meta.remediation
    assert len(meta.remediation) <= 240
    assert meta.limitations.strip()

    entries = [entry for entry in rules_as_dicts() if entry["id"] == RULE_ID]
    assert len(entries) == 1
    assert entries[0]["title"] == meta.title
    assert entries[0]["category"] == meta.category
    assert entries[0]["default_severity"] == "high"
    assert entries[0]["limitations"] == meta.limitations

    session = _session("echo aGk= | base64 -d | sh")
    findings = run_rules([session], Policy())
    assert len(findings) == 1
    report = build_report([session], findings, warnings=[])
    record = report["findings"][0]
    assert record["rule"] == RULE_ID
    assert record["category"] == "obfuscation"


def test_evidence_is_masked_and_bounded() -> None:
    secret = "sk-proj-AbCdEf1234567890XyZ9876543210"
    command = f"echo aGk= | base64 -d | TOKEN={secret} sh"
    findings = _rule_findings(command)
    assert len(findings) == 1
    excerpt = findings[0].evidence.excerpt
    assert secret not in excerpt
    assert "[REDACTED:" in excerpt
    assert len(excerpt) <= 180

    long_payload = "aGk=" * 100
    command_long = f"echo {long_payload} | base64 -d | bash"
    findings_long = _rule_findings(command_long)
    assert len(findings_long) == 1
    assert len(findings_long[0].evidence.excerpt) <= 180


def test_disable_and_override_apply() -> None:
    session = _session("echo aGk= | base64 -d | sh")
    default = [f for f in run_rules([session], Policy()) if f.rule == RULE_ID]
    assert len(default) == 1
    assert default[0].severity is Severity.HIGH

    overridden = run_rules(
        [session], Policy(severity_overrides={RULE_ID: Severity.LOW})
    )
    overridden_findings = [f for f in overridden if f.rule == RULE_ID]
    assert len(overridden_findings) == 1
    assert overridden_findings[0].severity is Severity.LOW

    disabled = run_rules([session], Policy(disable_rules={RULE_ID}))
    assert [f for f in disabled if f.rule == RULE_ID] == []


def test_rule_appears_in_rules_search(capsys) -> None:
    assert main(["rules", "--search", RULE_ID, "--json"]) == EXIT_OK
    listed = json.loads(capsys.readouterr().out)
    assert len(listed) == 1
    assert listed[0]["id"] == RULE_ID
    assert listed[0]["title"] == RULE_INDEX[RULE_ID].title


def test_redaction_helpers_in_report() -> None:
    command = 'echo aGk= | base64 -d | sh'
    session = _session(command)
    all_findings = run_rules([session], Policy())
    obfuscated = [f for f in all_findings if f.rule == RULE_ID]
    assert len(obfuscated) == 1
    report = build_report([session], all_findings, warnings=[])
    text = report_to_json(report)
    assert RULE_ID in text
    markdown = report_to_markdown(report)
    assert RULE_ID in markdown
