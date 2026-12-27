import json
from collections import Counter
import random
import re
import time
from pathlib import Path

import pytest

from agent_soc.cli import main
from agent_soc.custom_rules import MAX_FINDINGS_PER_CALL, MAX_RULES, Pattern
from agent_soc.policy import load_discovered_policies, load_policy

DOCS = Path(__file__).parents[1] / "docs" / "custom-rules.md"


def rule(**changes):
    values = {"id": "ACME_PUBLISH", "title": "Package published", "severity": "high",
              "target": "command", "pattern": r"\bnpm\s+publish\b", **changes}
    return "[[custom_rules]]\n" + "".join(
        f"{key} = {json.dumps(value)}\n" for key, value in values.items() if value is not None
    )


@pytest.fixture
def scan(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "xdg"))
    monkeypatch.chdir(tmp_path)

    def run(policy, *calls, command=("scan",), options=("--format", "json")):
        config = tmp_path / "policy.toml"
        config.write_text(policy, encoding="utf-8")
        transcript = tmp_path / "session.jsonl"
        transcript.write_text("".join(json.dumps({
            "type": "assistant", "sessionId": "s1", "cwd": "/work/app",
            "timestamp": "2026-01-01T00:00:00Z",
            "message": {"role": "assistant", "content": [
                {"type": "tool_use", "id": f"t{number}", "name": name, "input": data}]},
        }) + "\n" for number, (name, data) in enumerate(calls)), encoding="utf-8")
        code = main([*command, str(transcript), "--config", str(config), *options])
        return code, capsys.readouterr()

    return run


def custom(output):
    return [f for f in json.loads(output.out)["findings"] if f["category"] == "custom"]


@pytest.mark.parametrize(("example", "call"), [
    ("ACME_PACKAGE_PUBLISH", ("Bash", {"command": "cd pkg && npm publish"})),
    ("ACME_PRODUCTION_DEPLOY", ("Bash", {"command": "./deploy.sh --env=production"})),
    ("ACME_INFRA_WRITE", ("Write", {"file_path": "/work/app/infra/main.tf", "content": "x"})),
    ("ACME_INFRA_WRITE", ("Bash", {"command": "echo x > infra/main.tf"})),
    ("ACME_ADMIN_SITE", ("WebFetch", {"url": "https://admin.example.com/users"})),
])
def test_documented_examples(example, call, scan):
    blocks = re.findall(r"```toml\n(.*?)```", DOCS.read_text(encoding="utf-8"), re.S)
    code, output = scan("\n".join(blocks), call, ("Bash", {"command": "git status"}))
    assert code == 0
    assert [f["rule"] for f in custom(output)] == [example]


@pytest.mark.parametrize(("source", "message"), [
    (rule() + rule(), "custom_rules ACME_PUBLISH: id is defined more than once"),
    (rule(id="DESTRUCTIVE_RM"), "custom_rules DESTRUCTIVE_RM: id belongs to a built-in rule"),
    (rule(id="lower"), "custom_rules[1]: id must have"),
    (rule(id=None), "custom_rules[1]: id is missing"),
    (rule(severity="PRIVATE"), "custom_rules ACME_PUBLISH: severity must be one of"),
    (rule(target="PRIVATE"), "custom_rules ACME_PUBLISH: target must be one of"),
    (rule(extra="PRIVATE"), "custom_rules ACME_PUBLISH: unknown keys: extra"),
    (rule(pattern="PRIVATE["), "custom_rules ACME_PUBLISH: pattern is not a valid"),
    (rule(pattern=" "), "custom_rules ACME_PUBLISH: pattern must not be empty"),
    (rule(pattern="(PRIVATE)?"), "custom_rules ACME_PUBLISH: pattern matches empty text"),
    (rule(pattern="(?=PRIVATE)a"), "custom_rules ACME_PUBLISH: pattern uses look-around"),
    (rule(pattern=r"(PRIVATE)\1"), "custom_rules ACME_PUBLISH: pattern uses look-around"),
    (rule(pattern="(a{999}){999}"), "custom_rules ACME_PUBLISH: pattern is too complex"),
    (rule(pattern="P" * 501), "custom_rules ACME_PUBLISH: pattern is too long"),
    (rule(title="PRIVATE\x1b[2J"), "custom_rules ACME_PUBLISH: title must be one line"),
    ("custom_rules = 1", "custom_rules must be an array of tables"),
    ("".join(rule(id=f"ACME_{n}") for n in range(MAX_RULES + 1)), "custom_rules has too many rules"),
    ("".join(rule(id=f"ACME_{n}", pattern="a{200}") for n in range(11)), "too complex together"),
])
def test_errors_name_the_rule_but_not_its_content(source, message, scan):
    code, output = scan(source, ("Bash", {"command": "ls"}))
    assert code == 1
    assert message in output.err
    assert "PRIVATE" not in output.err


def test_matcher_agrees_with_re():
    rng = random.Random(7)
    atoms = ["a", "b", "B", " ", r"\w", r"\s", r"\d", ".", "[ab]", "[^a]", r"\b", r"\B", "^", "$"]

    def build(depth=0):
        choice = rng.random()
        if depth > 3 or choice < 0.45:
            return rng.choice(atoms)
        if choice < 0.65:
            return build(depth + 1) + build(depth + 1)
        if choice < 0.75:
            return f"(?:{build(depth + 1)}|{build(depth + 1)})"
        return f"(?:{build(depth + 1)}){rng.choice(['*', '+', '?', '{2}', '{1,3}', '*?', '{2,}'])}"

    compared = 0
    for _ in range(1500):
        source = rng.choice(["", "(?i)", "(?m)", "(?s)"]) + build()
        try:
            pattern = Pattern(source)
        except ValueError:
            continue
        for _ in range(8):
            text = "".join(rng.choice("abAB1 .\n_é") for _ in range(rng.randint(1, 9)))
            if text:
                assert (pattern.search(text) is None) == (re.search(source, text) is None), (source, text)
                compared += 1
    assert compared > 3000


@pytest.mark.parametrize("source", [
    "(a+)+$", "(a|a)*b", "(.*)*x", "a.*a.*a.*a.*b", r"(\w|\W)*\w(\w|\W){60}Q",
])
def test_hostile_pattern_cannot_hang(source):
    # With re, the first of these needs about 2**50000 steps.
    start = time.perf_counter()
    Pattern(source).search("a" * 50_000 + "!")
    assert time.perf_counter() - start < 5


def test_a_project_file_cannot_drop_or_redefine_a_global_rule(tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))
    (tmp_path / "agent-soc").mkdir()
    (tmp_path / "agent-soc" / "config.toml").write_text(rule(), encoding="utf-8")
    project = tmp_path / ".agent-soc.toml"
    for text, ids in (("custom_rules = []", ["ACME_PUBLISH"]),
                      (rule(id="ACME_OTHER"), ["ACME_PUBLISH", "ACME_OTHER"])):
        project.write_text(text, encoding="utf-8")
        assert [r.id for r in load_discovered_policies(project_dir=tmp_path).custom_rules] == ids
    for text in (rule(pattern="never"), 'disable_rules = ["ACME_PUBLISH"]'):
        project.write_text(text, encoding="utf-8")
        with pytest.raises(ValueError, match="ACME_PUBLISH"):
            load_discovered_policies(project_dir=tmp_path)


def test_policy_settings_apply(scan, tmp_path):
    call = ("Bash", {"command": "npm publish"})
    assert scan(rule(), call, options=("--format", "json", "--fail-on", "high"))[0] == 2
    assert not custom(scan('disable_rules = ["ACME_PUBLISH"]\n' + rule(), call)[1])
    assert not custom(scan('min_severity = "critical"\n' + rule(), call)[1])
    lowered = custom(scan(rule() + '[severity_overrides]\nACME_PUBLISH = "low"\n', call)[1])
    assert [f["severity"] for f in lowered] == ["low"]
    baseline = str(tmp_path / "baseline.json")
    scan(rule(), call, options=("--write-baseline", baseline))
    assert not custom(scan(rule(), call, options=("--format", "json", "--baseline", baseline))[1])


def test_evidence_is_masked_in_every_format(scan):
    token = "gh" + "p_" + "A1b2C3d4E5" * 4
    call = ("Bash", {"command": f"npm publish --token {token}"})
    for style in ("json", "md", "sarif"):
        _, output = scan(rule(pattern=r"publish.*"), call, options=("--format", style))
        assert "ACME_PUBLISH" in output.out and token not in output.out


def test_replay_shows_custom_rules(scan, tmp_path):
    page = tmp_path / "replay.html"
    code, _ = scan(rule(remediation="Check <b>it</b>."), ("Bash", {"command": "npm publish"}),
                   command=("replay",), options=("-o", str(page)))
    assert code == 0
    html = page.read_text(encoding="utf-8")
    assert "ACME_PUBLISH" in html and "Check &lt;b&gt;it&lt;/b&gt;." in html


def test_remediation_cannot_add_markdown(scan):
    _, output = scan(rule(remediation="[ok](https://x.example) <img>"),
                     ("Bash", {"command": "npm publish"}), options=())
    assert r"\[ok\](https://x.example) \<img\>" in output.out


def test_no_custom_rules_by_default(tmp_path):
    config = tmp_path / "policy.toml"
    config.write_text("", encoding="utf-8")
    assert load_policy(config).custom_rules == ()


@pytest.mark.parametrize("policy", ["", rule(), 'disable_rules = ["ACME_PUBLISH"]\n' + rule()])
def test_stats_and_scan_agree(scan, tmp_path, capsys, policy):
    _, output = scan(policy, ("Bash", {"command": "npm publish"}), ("Bash", {"command": "sudo ls"}))
    findings = json.loads(output.out)["findings"]
    assert main(["stats", "--source", "claude", "--claude-dir", str(tmp_path),
                 "--config", str(tmp_path / "policy.toml"), "--json"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["by_rule"] == Counter(f["rule"] for f in findings)
    assert data["by_rule"].get("ACME_PUBLISH", 0) == int(policy == rule())


def test_explicit_config_in_mcp_and_hook(scan, tmp_path, monkeypatch):
    from agent_soc import hook, mcp_server

    scan(rule(), ("Bash", {"command": "npm publish"}))
    path = str(tmp_path / "session.jsonl")
    config = str(tmp_path / "policy.toml")
    args = {"path": path, "format": "json", "config": config}
    result = mcp_server.call_tool("scan_transcript", args)
    assert "ACME_PUBLISH" in result["content"][0]["text"]
    payload = {"hook_event_name": "SessionEnd", "transcript_path": path}
    monkeypatch.setattr(hook, "_load_payload", lambda: payload)
    assert hook.run_hook(config=config) == 2
    assert hook.run_hook(no_config=True) == 0


@pytest.mark.parametrize(("source", "text"), [
    (r"foo\n", "foo\n"), ("foo$", "foo\n\n"), (r"foo\Z", "foo\n"),
    ("(?i)i", "İ"), ("(?i)[a-z]", "İ"), ("(?i)[A-Z]", "K"),
])
def test_boundary_and_case_matching(source, text):
    assert (Pattern(source).search(text) is None) == (re.search(source, text) is None)


def test_private_key_is_not_echoed(scan):
    token = "gh" + "p_" + "A1b2C3d4E5" * 4
    code, output = scan(rule(**{token: "value"}), ("Bash", {"command": "ls"}))
    assert code == 1 and token not in output.err


def test_replay_workspace_and_threshold(scan, tmp_path):
    config = 'workspace = "/work"\n' + rule(target="path", pattern="^app/infra/")
    for prefix in ("", 'min_severity = "critical"\n'):
        page = tmp_path / ("filtered.html" if prefix else "replay.html")
        code, _ = scan(prefix + config, ("Write", {"file_path": "/work/app/infra/main.tf"}),
                       command=("replay",), options=("-o", str(page)))
        assert code == 0
        assert ("ACME_PUBLISH" in page.read_text(encoding="utf-8")) == (not prefix)


def test_action_with_explicit_config(scan, tmp_path):
    import io
    import subprocess
    import sys

    from scripts import github_action

    scan(rule(), ("Bash", {"command": "npm publish"}))
    output = tmp_path / "output"
    env = {"GITHUB_WORKSPACE": str(tmp_path), "INPUT_PATH": str(tmp_path / "session.jsonl"),
           "INPUT_CONFIG": str(tmp_path / "policy.toml"), "INPUT_FAIL_ON": "high",
           "GITHUB_OUTPUT": str(output), "GITHUB_STEP_SUMMARY": str(tmp_path / "summary")}

    def run(cmd, **kwargs):
        return subprocess.run([sys.executable, "-m", "agent_soc", *cmd[1:]], **kwargs)

    assert github_action.main(env=env, run=run, out=io.StringIO(), err=io.StringIO()) == 2
    assert "findings=1" in output.read_text(encoding="utf-8")


@pytest.mark.parametrize("style", ["json", "md", "sarif"])
def test_custom_output_and_exit_threshold(scan, style):
    call = ("Bash", {"command": "npm publish"})
    for threshold, expected in (("high", 2), ("critical", 0)):
        code, output = scan(rule(), call, options=("--format", style, "--fail-on", threshold))
        assert code == expected
        assert "ACME_PUBLISH" in output.out
        if style == "sarif":
            run = json.loads(output.out)["runs"][0]
            result = next(r for r in run["results"] if r["ruleId"] == "ACME_PUBLISH")
            descriptor = run["tool"]["driver"]["rules"][result["ruleIndex"]]
            assert descriptor["id"] == result["ruleId"]
            assert descriptor["properties"]["category"] == "custom"


def test_rules_json_includes_custom_rules(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "xdg"))
    monkeypatch.chdir(tmp_path)
    config = tmp_path / "policy.toml"
    config.write_text(rule(), encoding="utf-8")
    assert main(["rules", "--json", "--config", str(config)]) == 0
    rules = json.loads(capsys.readouterr().out)
    builtin = [r for r in rules if r["id"] == "DESTRUCTIVE_RM"]
    custom_entries = [r for r in rules if r["id"] == "ACME_PUBLISH"]
    assert len(builtin) == 1
    assert len(custom_entries) == 1
    entry = custom_entries[0]
    assert list(entry.keys()) == list(builtin[0].keys())
    assert entry == {
        "id": "ACME_PUBLISH",
        "title": "Package published",
        "category": "custom",
        "default_severity": "high",
        "description": "A custom policy rule matches a command value.",
        "remediation": "",
        "limitations": (
            "Checks only the configured command target. "
            "The rule pattern is configured locally and is not shown."
        ),
    }
    assert r"\bnpm\s+publish\b" not in json.dumps(entry)
    assert "npm" not in json.dumps(entry)


@pytest.mark.parametrize(("target", "label"), [("command", "command"), ("path", "path"), ("url", "url")])
def test_rules_json_custom_rule_is_target_based(target, label, tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "xdg"))
    monkeypatch.chdir(tmp_path)
    config = tmp_path / "policy.toml"
    config.write_text(rule(target=target, remediation="Check it."), encoding="utf-8")
    assert main(["rules", "--json", "--config", str(config)]) == 0
    entry = next(r for r in json.loads(capsys.readouterr().out) if r["id"] == "ACME_PUBLISH")
    assert entry["category"] == "custom"
    assert entry["default_severity"] == "high"
    assert f"matches a {label} value" in entry["description"]
    assert f"configured {label} target" in entry["limitations"]
    assert entry["remediation"] == "Check it."
    assert r"\bnpm\s+publish\b" not in json.dumps(entry)


def test_rules_json_preserves_defaults_without_config(tmp_path, monkeypatch, capsys):
    from agent_soc.report import rules_as_dicts

    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "xdg"))
    monkeypatch.chdir(tmp_path)
    assert main(["rules", "--json"]) == 0
    rules = json.loads(capsys.readouterr().out)
    assert rules == rules_as_dicts()
    assert not any(r["category"] == "custom" for r in rules)


def test_rules_no_config_ignores_discovered_custom_rules(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "xdg"))
    (tmp_path / "xdg" / "agent-soc").mkdir(parents=True)
    (tmp_path / "xdg" / "agent-soc" / "config.toml").write_text(rule(), encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    assert main(["rules", "--json", "--no-config"]) == 0
    rules = json.loads(capsys.readouterr().out)
    assert not any(r["id"] == "ACME_PUBLISH" for r in rules)


def _make_rule(pattern: str, rule_id: str = "TEST_RULE") -> str:
    """Build a [[custom_rules]] block for a rule with the given pattern."""
    return (
        "[[custom_rules]]\n"
        f'id = "{rule_id}"\n'
        'title = "Test rule"\n'
        'severity = "high"\n'
        'target = "command"\n'
        f'pattern = "{pattern}"\n'
    )


def test_custom_findings_per_call_capped(scan, tmp_path):
    """With more than 10 matching rules, only the first 10 findings are returned per call."""
    # Use a pattern that matches "npm publish" so all 15 rules trigger on each call
    pattern = r".*npm publish.*"
    policy_content = "".join(
        _make_rule(pattern, rule_id=f"RULE_{i}") for i in range(15)
    )
    calls = [("Bash", {"command": "npm publish"}) for _ in range(12)]
    transcript = tmp_path / "session.jsonl"
    transcript.write_text(
        "".join(
            json.dumps(
                {"type": "assistant", "sessionId": "s1", "cwd": "/work/app", "timestamp": "2026-01-01T00:00:00Z", "message": {"role": "assistant", "content": [{"type": "tool_use", "id": f"t{number}", "name": "Bash", "input": {"command": "npm publish"}}]}}
            )
            + "\n"
            for number, (name, data) in enumerate(calls)
        ),
        encoding="utf-8",
    )
    code, output = scan(policy_content, *calls, options=("--format", "json"))
    assert code == 0
    findings = json.loads(output.out)["findings"]
    custom_findings = [f for f in findings if f["category"] == "custom"]
    # With 15 matching rules and cap of 10, each call should produce exactly 10 findings.
    # Total should be 12 * 10 = 120 custom findings.
    assert len(custom_findings) == 12 * MAX_FINDINGS_PER_CALL, (
        f"Expected {12 * MAX_FINDINGS_PER_CALL} custom findings (12 calls x 10 cap), "
        f"got {len(custom_findings)}"
    )


def test_custom_findings_per_call_with_10_or_fewer(scan, tmp_path):
    """With 10 or fewer matching rules, all are returned (no cap applied)."""
    # Use a pattern that matches "npm publish" so all 8 rules trigger
    pattern = r".*npm publish.*"
    policy_content = "".join(
        _make_rule(pattern, rule_id=f"RULE_{i}") for i in range(8)
    )
    calls = [("Bash", {"command": "npm publish"})]
    transcript = tmp_path / "session.jsonl"
    transcript.write_text(
        json.dumps(
            {"type": "assistant", "sessionId": "s1", "cwd": "/work/app", "timestamp": "2026-01-01T00:00:00Z", "message": {"role": "assistant", "content": [{"type": "tool_use", "id": "t1", "name": "Bash", "input": {"command": "npm publish"}}]}}
        )
        + "\n",
        encoding="utf-8",
    )
    code, output = scan(policy_content, *calls, options=("--format", "json"))
    assert code == 0
    findings = json.loads(output.out)["findings"]
    custom_findings = [f for f in findings if f["category"] == "custom"]
    # 8 rules should all be returned since 8 <= 10
    assert len(custom_findings) == 8, f"Expected 8 custom findings, got {len(custom_findings)}"
