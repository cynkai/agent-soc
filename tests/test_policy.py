import json
from pathlib import Path

import pytest

from agent_soc.cli import EXIT_ERROR, _load_policy, build_parser, main
from agent_soc.models import Severity
from agent_soc.policy import load_policy


@pytest.mark.parametrize(("source", "message"), [
    ("workspace = [", "config error"),
    ("allow_write = " + "[" * 2000 + "]" * 2000, "config error"),
    *((f"workspace = {value}", "workspace must be a string")
      for value in ("false", "0", "0.0", "[]", "{}")),
    ('allow_write = ["ok", 1]', "allow_write must be a list of strings"),
    ('allow_domains = "example.org"', "allow_domains must be a list of strings"),
    ("disable_rules = [false]", "disable_rules must be a list of strings"),
    ("severity_overrides = []", "severity_overrides must be a table"),
    ("severity_overrides.TEST = 1", "severity override for TEST must be a string"),
    ('severity_overrides.TEST = "bad"', "severity override for TEST: unknown severity"),
    ('min_severity = "bad"', "min_severity: unknown severity"),
    ("min_severity = false", "min_severity must be a string"),
])
def test_invalid_policy_before_cli_overrides(source, message, tmp_path, clean_fixture, capsys):
    config = tmp_path / "policy.toml"
    config.write_text(source, encoding="utf-8")
    args = ["scan", str(clean_fixture), "--config", str(config),
            "--workspace", "override", "--min-severity", "info"]
    assert main(args) == EXIT_ERROR
    output = capsys.readouterr()
    assert not output.out
    assert "agent-soc: config error:" in output.err and message in output.err
    assert main([*args, "--summary"]) == EXIT_ERROR
    output = capsys.readouterr()
    assert not output.err
    assert json.loads(output.out)["findings"] == 0


def test_unexpandable_config(monkeypatch, capsys):
    def fail(path):
        raise RuntimeError("no home")

    monkeypatch.setattr("pathlib.Path.expanduser", fail)
    assert main(["scan", "--config", "~/policy"]) == EXIT_ERROR
    assert "cannot expand config path" in capsys.readouterr().err


@pytest.mark.parametrize("options", [
    ["--config", "explicit.toml"],
    ["--config", "explicit.toml", "--no-config"],
    ["--no-config", "--config", "explicit.toml"],
])
def test_explicit_policy_precedence(options, tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "no-global-config"))
    (tmp_path / ".agent-soc.toml").write_text('disable_rules = ["OUTBOUND_NETWORK"]')
    config = tmp_path / "explicit.toml"
    config.write_text('workspace = ""\nmin_severity = " HIGH "\nallow_write = ["logs"]')
    assert load_policy(config).workspace is None
    assert load_policy(config).min_severity == Severity.HIGH
    args = build_parser().parse_args(["scan", *options, "--workspace", "override",
                                      "--min-severity", "info"])
    policy = _load_policy(args)
    assert policy.workspace == "override"
    assert policy.min_severity == Severity.INFO
    assert policy.allow_write == ["logs"]
    assert not policy.disable_rules

from agent_soc.policy import discover_policy_paths, global_config_path, load_discovered_policies


FIXTURES = Path(__file__).parent / "fixtures" / "policy"


def test_unknown_disable_rule_rejected():
    with pytest.raises(ValueError, match="disable_rules references unknown rule 'NOT_A_REAL_RULE'"):
        load_policy(FIXTURES / "unknown_rule_disable.toml")


def test_unknown_severity_override_rule_rejected():
    with pytest.raises(ValueError, match="severity_overrides references unknown rule 'NOT_A_REAL_RULE'"):
        load_policy(FIXTURES / "unknown_rule_override.toml")


def test_empty_list_entry_rejected():
    with pytest.raises(ValueError, match=r"allow_domains\[1\] must not be empty"):
        load_policy(FIXTURES / "empty_entry.toml")


def test_duplicate_disable_rule_rejected():
    with pytest.raises(ValueError, match="disable_rules contains duplicate entries: DESTRUCTIVE_RM"):
        load_policy(FIXTURES / "duplicate_disable.toml")


def test_conflicting_disable_and_severity_override_rejected():
    with pytest.raises(ValueError, match="conflicting settings: rules are both disabled and severity-overridden: DESTRUCTIVE_RM"):
        load_policy(FIXTURES / "conflicting_disable_override.toml")


def test_discovered_policy_precedence_global_then_project(tmp_path, monkeypatch):
    xdg = tmp_path / "xdg"
    global_dir = xdg / "agent-soc"
    global_dir.mkdir(parents=True)
    (global_dir / "config.toml").write_text((FIXTURES / "global_base.toml").read_text(), encoding="utf-8")
    project = tmp_path / "project"
    project.mkdir()
    (project / ".agent-soc.toml").write_text((FIXTURES / "project_override.toml").read_text(), encoding="utf-8")

    monkeypatch.setenv("XDG_CONFIG_HOME", str(xdg))
    monkeypatch.chdir(project)

    paths = discover_policy_paths()
    assert paths == [global_dir / "config.toml", Path(".agent-soc.toml")]

    policy = load_discovered_policies()
    # Project overrides global by key.
    assert policy.min_severity == Severity.HIGH
    assert policy.allow_domains == ["project.example"]
    # Project replaced severity_overrides table.
    assert policy.severity_overrides == {"DESTRUCTIVE_RM": Severity.MEDIUM}
    # Global disable_rules remains because project did not set the key.
    assert policy.disable_rules == {"OUTBOUND_NETWORK"}
    assert policy.sources == [str(global_dir / "config.toml"), ".agent-soc.toml"]


def test_cross_source_conflict_resolves_to_project(tmp_path, monkeypatch):
    xdg = tmp_path / "xdg"
    global_dir = xdg / "agent-soc"
    global_dir.mkdir(parents=True)
    # Global disables a rule...
    (global_dir / "config.toml").write_text(
        'disable_rules = ["DESTRUCTIVE_RM"]\nmin_severity = "low"\n',
        encoding="utf-8",
    )
    project = tmp_path / "project"
    project.mkdir()
    # ...project overrides its severity (explicit higher-precedence intent).
    (project / ".agent-soc.toml").write_text(
        "[severity_overrides]\nDESTRUCTIVE_RM = \"medium\"\n",
        encoding="utf-8",
    )

    monkeypatch.setenv("XDG_CONFIG_HOME", str(xdg))
    monkeypatch.chdir(project)

    policy = load_discovered_policies()
    assert policy.disable_rules == set()
    assert policy.severity_overrides == {"DESTRUCTIVE_RM": Severity.MEDIUM}
    assert policy.min_severity == Severity.LOW


def test_explicit_config_ignores_global_and_project(tmp_path, monkeypatch):
    xdg = tmp_path / "xdg"
    global_dir = xdg / "agent-soc"
    global_dir.mkdir(parents=True)
    (global_dir / "config.toml").write_text('min_severity = "critical"\n', encoding="utf-8")
    project = tmp_path / "project"
    project.mkdir()
    monkeypatch.chdir(project)
    monkeypatch.setenv("XDG_CONFIG_HOME", str(xdg))
    (project / ".agent-soc.toml").write_text('min_severity = "high"\n', encoding="utf-8")
    explicit = project / "explicit.toml"
    explicit.write_text('min_severity = "low"\n', encoding="utf-8")

    args = build_parser().parse_args(["scan", "--config", str(explicit)])
    policy = _load_policy(args)
    assert policy.min_severity == Severity.LOW
    assert policy.sources == [str(explicit)]


def test_no_config_ignores_global_and_project(tmp_path, monkeypatch):
    xdg = tmp_path / "xdg"
    global_dir = xdg / "agent-soc"
    global_dir.mkdir(parents=True)
    (global_dir / "config.toml").write_text('min_severity = "critical"\n', encoding="utf-8")
    project = tmp_path / "project"
    project.mkdir()
    monkeypatch.chdir(project)
    monkeypatch.setenv("XDG_CONFIG_HOME", str(xdg))
    (project / ".agent-soc.toml").write_text('min_severity = "high"\n', encoding="utf-8")

    args = build_parser().parse_args(["scan", "--no-config"])
    policy = _load_policy(args)
    assert policy.min_severity == Severity.INFO
    assert policy.sources == []


def test_malformed_global_config_is_reported(tmp_path, monkeypatch, clean_fixture, capsys):
    xdg = tmp_path / "xdg"
    global_dir = xdg / "agent-soc"
    global_dir.mkdir(parents=True)
    (global_dir / "config.toml").write_text('disable_rules = ["NOT_A_REAL_RULE"]\n', encoding="utf-8")
    project = tmp_path / "project"
    project.mkdir()
    monkeypatch.chdir(project)
    monkeypatch.setenv("XDG_CONFIG_HOME", str(xdg))

    assert main(["scan", str(clean_fixture), "--quiet"]) == EXIT_ERROR
    err = capsys.readouterr().err
    assert "config error" in err
    assert "NOT_A_REAL_RULE" in err


def test_cli_merges_global_and_project_config(tmp_path, monkeypatch, suspicious_fixture, capsys):
    xdg = tmp_path / "xdg"
    global_dir = xdg / "agent-soc"
    global_dir.mkdir(parents=True)
    (global_dir / "config.toml").write_text(
        'disable_rules = ["DESTRUCTIVE_RM"]\n', encoding="utf-8"
    )
    project = tmp_path / "project"
    project.mkdir()
    (project / ".agent-soc.toml").write_text('min_severity = "low"\n', encoding="utf-8")
    monkeypatch.chdir(project)
    monkeypatch.setenv("XDG_CONFIG_HOME", str(xdg))

    rc = main(["scan", str(suspicious_fixture), "--format", "json"])
    assert rc == 0
    report = json.loads(capsys.readouterr().out)
    rules = {f["rule"] for f in report["findings"]}
    assert "DESTRUCTIVE_RM" not in rules


def test_cross_source_conflict_resolves_to_project_disable(tmp_path, monkeypatch):
    xdg = tmp_path / "xdg"
    global_dir = xdg / "agent-soc"
    global_dir.mkdir(parents=True)
    (global_dir / "config.toml").write_text(
        "[severity_overrides]\nDESTRUCTIVE_RM = \"high\"\n",
        encoding="utf-8",
    )
    project = tmp_path / "project"
    project.mkdir()
    (project / ".agent-soc.toml").write_text('disable_rules = ["DESTRUCTIVE_RM"]\n', encoding="utf-8")
    monkeypatch.setenv("XDG_CONFIG_HOME", str(xdg))
    monkeypatch.chdir(project)

    policy = load_discovered_policies()
    assert policy.disable_rules == {"DESTRUCTIVE_RM"}
    assert policy.severity_overrides == {}


def test_project_can_clear_global_disable_rules(tmp_path, monkeypatch):
    xdg = tmp_path / "xdg"
    global_dir = xdg / "agent-soc"
    global_dir.mkdir(parents=True)
    (global_dir / "config.toml").write_text('disable_rules = ["DESTRUCTIVE_RM"]\n', encoding="utf-8")
    project = tmp_path / "project"
    project.mkdir()
    (project / ".agent-soc.toml").write_text('disable_rules = []\nmin_severity = "medium"\n', encoding="utf-8")
    monkeypatch.setenv("XDG_CONFIG_HOME", str(xdg))
    monkeypatch.chdir(project)

    policy = load_discovered_policies()
    assert policy.disable_rules == set()
    assert policy.min_severity == Severity.MEDIUM
