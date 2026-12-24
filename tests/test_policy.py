import json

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
    (tmp_path / ".agent-soc.toml").write_text('disable_rules = ["LOCAL"]')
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
