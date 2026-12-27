import json
import os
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


from agent_soc.policy import discover_policy_paths, load_discovered_policies


def _policy_bytes_of_size(size: int, body: str = 'min_severity = "low"\n') -> bytes:
    pad = size - len(body)
    assert pad >= 2
    return (body + "#" + "x" * (pad - 2) + "\n").encode("utf-8")


def test_policy_exact_size_limit_loads(tmp_path):
    from agent_soc.policy import MAX_POLICY_BYTES, load_policy_with_preset

    config = tmp_path / "boundary.toml"
    config.write_bytes(_policy_bytes_of_size(MAX_POLICY_BYTES))
    assert config.stat().st_size == MAX_POLICY_BYTES
    assert load_policy(config).min_severity == Severity.LOW
    assert load_policy_with_preset("strict", config_path=config).min_severity == Severity.LOW


def test_oversized_explicit_policy_rejected(tmp_path, clean_fixture, capsys):
    from agent_soc.policy import MAX_POLICY_BYTES, load_policy_with_preset

    marker = "private-policy-marker"
    config = tmp_path / "oversized.toml"
    config.write_bytes(b"#" + marker.encode() + b"x" * MAX_POLICY_BYTES)
    with pytest.raises(ValueError, match="policy file too large") as exc:
        load_policy(config)
    assert marker not in str(exc.value)
    with pytest.raises(ValueError, match="policy file too large"):
        load_policy_with_preset("strict", config_path=config)
    assert main(["scan", str(clean_fixture), "--config", str(config), "--no-config"]) == EXIT_ERROR
    err = capsys.readouterr().err
    assert "config error" in err and "policy file too large" in err
    assert marker not in err


@pytest.mark.parametrize("kind", ["global", "project"])
def test_oversized_discovered_policy_rejected(kind, tmp_path, monkeypatch):
    from agent_soc.policy import MAX_POLICY_BYTES, load_policy_with_preset

    xdg = tmp_path / "xdg"
    project = tmp_path / "project"
    project.mkdir()
    monkeypatch.setenv("XDG_CONFIG_HOME", str(xdg))
    if kind == "global":
        target = xdg / "agent-soc" / "config.toml"
        target.parent.mkdir(parents=True)
    else:
        target = project / ".agent-soc.toml"
    target.write_bytes(b"#" + b"x" * MAX_POLICY_BYTES)
    with pytest.raises(ValueError, match="policy file too large"):
        load_discovered_policies(project_dir=project)
    with pytest.raises(ValueError, match="policy file too large"):
        load_policy_with_preset("strict", project_dir=project)


def test_policy_symlinks_rejected(tmp_path, monkeypatch):
    from agent_soc.policy import load_policy_with_preset

    target = tmp_path / "real.toml"
    target.write_text('min_severity = "low"\n', encoding="utf-8")
    link = tmp_path / "link.toml"
    link.symlink_to(target)
    with pytest.raises(ValueError, match="expected regular policy file"):
        load_policy(link)
    with pytest.raises(ValueError, match="expected regular policy file"):
        load_policy_with_preset("strict", config_path=link)
    broken = tmp_path / "broken.toml"
    broken.symlink_to(tmp_path / "missing.toml")
    with pytest.raises(ValueError, match="expected regular policy file"):
        load_policy(broken)

    xdg = tmp_path / "xdg"
    global_config = xdg / "agent-soc" / "config.toml"
    global_config.parent.mkdir(parents=True)
    global_config.symlink_to(target)
    project = tmp_path / "project"
    project.mkdir()
    project_config = project / ".agent-soc.toml"
    project_config.symlink_to(target)
    monkeypatch.setenv("XDG_CONFIG_HOME", str(xdg))
    with pytest.raises(ValueError, match="expected regular policy file"):
        load_discovered_policies(project_dir=project)
    project_config.unlink()
    with pytest.raises(ValueError, match="expected regular policy file"):
        load_discovered_policies(project_dir=project)
    with pytest.raises(ValueError, match="expected regular policy file"):
        load_policy_with_preset("strict", project_dir=project)


def test_policy_non_regular_input_rejected(tmp_path, monkeypatch):
    from agent_soc.policy import load_policy_with_preset

    directory = tmp_path / "config-dir"
    directory.mkdir()
    with pytest.raises(ValueError, match="expected regular policy file"):
        load_policy(directory)
    with pytest.raises(ValueError, match="expected regular policy file"):
        load_policy_with_preset("strict", config_path=directory)
    if hasattr(os, "mkfifo"):
        fifo = tmp_path / "config.fifo"
        os.mkfifo(fifo)
        with pytest.raises(ValueError, match="expected regular policy file"):
            load_policy(fifo)
        project = tmp_path / "project"
        project.mkdir()
        discovered_fifo = project / ".agent-soc.toml"
        os.mkfifo(discovered_fifo)
        monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "xdg"))
        with pytest.raises(ValueError, match="expected regular policy file"):
            load_discovered_policies(project_dir=project)
        with pytest.raises(ValueError, match="expected regular policy file"):
            load_policy_with_preset("strict", project_dir=project)


def test_explicit_max_bytes_override(tmp_path):
    from agent_soc.policy import load_policy_with_preset

    config = tmp_path / "policy.toml"
    config.write_text('min_severity = "low"\n', encoding="utf-8")
    size = config.stat().st_size
    assert load_policy(config, max_bytes=size).min_severity == Severity.LOW
    with pytest.raises(ValueError, match="policy file too large"):
        load_policy(config, max_bytes=size - 1)
    with pytest.raises(ValueError, match="policy file too large"):
        load_policy_with_preset("strict", config_path=config, max_bytes=size - 1)


def test_valid_policy_loads_via_all_entries(tmp_path, monkeypatch):
    from agent_soc.policy import load_policy_with_preset

    xdg = tmp_path / "xdg"
    global_dir = xdg / "agent-soc"
    global_dir.mkdir(parents=True)
    (global_dir / "config.toml").write_text('min_severity = "medium"\n', encoding="utf-8")
    project = tmp_path / "project"
    project.mkdir()
    (project / ".agent-soc.toml").write_text('allow_domains = ["example.org"]\n', encoding="utf-8")
    explicit = tmp_path / "explicit.toml"
    explicit.write_text('min_severity = "high"\n', encoding="utf-8")
    monkeypatch.setenv("XDG_CONFIG_HOME", str(xdg))

    assert load_policy(explicit).min_severity == Severity.HIGH
    discovered = load_discovered_policies(project_dir=project)
    assert discovered.min_severity == Severity.MEDIUM
    assert discovered.allow_domains == ["example.org"]
    preset = load_policy_with_preset("relaxed", config_path=explicit)
    assert preset.min_severity == Severity.HIGH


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

def test_builtin_preset_names_are_stable():
    from agent_soc.policy import PRESET_NAMES, preset_names

    assert PRESET_NAMES == ("default", "relaxed", "strict")
    assert preset_names() == PRESET_NAMES


def test_unknown_builtin_preset_has_clear_diagnostics():
    from agent_soc.policy import get_builtin_preset

    with pytest.raises(ValueError, match=r"unknown policy preset 'nope'; known presets: default, relaxed, strict"):
        get_builtin_preset("nope")


def test_default_preset_is_identity():
    from agent_soc.policy import get_builtin_preset

    policy = get_builtin_preset("default")
    assert policy.workspace is None
    assert policy.allow_write == []
    assert policy.allow_domains == []
    assert policy.disable_rules == set()
    assert policy.severity_overrides == {}
    assert policy.min_severity == Severity.INFO
    assert policy.sources == []


def test_relaxed_preset_is_deterministic():
    from agent_soc.policy import get_builtin_preset

    policy = get_builtin_preset("relaxed")
    assert policy.min_severity == Severity.MEDIUM
    assert policy.disable_rules == {"OUTBOUND_NETWORK"}
    assert policy.severity_overrides == {}


def test_strict_preset_is_deterministic():
    from agent_soc.policy import get_builtin_preset

    policy = get_builtin_preset("strict")
    assert policy.min_severity == Severity.INFO
    assert policy.disable_rules == set()
    assert policy.severity_overrides == {
        "GIT_HISTORY_REWRITE": Severity.HIGH,
        "INSTRUCTION_FILE_MODIFIED": Severity.HIGH,
        "OUTBOUND_NETWORK": Severity.MEDIUM,
        "PERMISSION_WIDENING": Severity.HIGH,
        "SUDO_EXECUTION": Severity.HIGH,
        "TRUSTED_AUTOMATION_MODIFIED": Severity.HIGH,
        "WRITE_OUTSIDE_WORKSPACE": Severity.HIGH,
    }


def test_builtin_presets_reference_only_known_rules():
    from agent_soc.policy import BUILTIN_PRESETS
    from agent_soc.rules import RULES

    known = {rule.id for rule in RULES}
    for name, data in BUILTIN_PRESETS.items():
        for rule in data.get("disable_rules", []):
            assert rule in known, (name, rule)
        for rule in data.get("severity_overrides", {}):
            assert rule in known, (name, rule)


def test_load_policy_with_preset_unknown_name():
    from agent_soc.policy import load_policy_with_preset

    with pytest.raises(ValueError, match=r"unknown policy preset 'bogus'; known presets: default, relaxed, strict"):
        load_policy_with_preset("bogus")


def test_load_policy_with_preset_default_no_config_preserves_behavior():
    from agent_soc.policy import load_policy_with_preset

    policy = load_policy_with_preset("default", no_config=True)
    assert policy.min_severity == Severity.INFO
    assert policy.disable_rules == set()
    assert policy.severity_overrides == {}
    assert policy.sources == []


def test_load_policy_with_preset_relaxed_no_config():
    from agent_soc.policy import load_policy_with_preset

    policy = load_policy_with_preset("relaxed", no_config=True)
    assert policy.min_severity == Severity.MEDIUM
    assert policy.disable_rules == {"OUTBOUND_NETWORK"}
    assert policy.sources == ["preset:relaxed"]


def test_explicit_config_overrides_preset(tmp_path):
    from agent_soc.policy import load_policy_with_preset

    config = tmp_path / "policy.toml"
    config.write_text('min_severity = "low"\ndisable_rules = []\n', encoding="utf-8")
    policy = load_policy_with_preset("relaxed", config_path=config)
    # Config wins over preset (relaxed sets min_severity=medium, disable_rules=[OUTBOUND_NETWORK]).
    assert policy.min_severity == Severity.LOW
    assert policy.disable_rules == set()
    assert policy.sources == ["preset:relaxed", str(config)]


def test_explicit_config_overrides_preset_severity_conflict(tmp_path):
    from agent_soc.policy import load_policy_with_preset

    config = tmp_path / "policy.toml"
    # strict preset raises SUDO_EXECUTION to high; config explicitly disables it.
    config.write_text('disable_rules = ["SUDO_EXECUTION"]\n', encoding="utf-8")
    policy = load_policy_with_preset("strict", config_path=config)
    assert "SUDO_EXECUTION" in policy.disable_rules
    assert "SUDO_EXECUTION" not in policy.severity_overrides
    assert policy.severity_overrides["OUTBOUND_NETWORK"] == Severity.MEDIUM


def test_discovered_config_overrides_preset(tmp_path, monkeypatch):
    from agent_soc.policy import load_policy_with_preset

    xdg = tmp_path / "xdg"
    global_dir = xdg / "agent-soc"
    global_dir.mkdir(parents=True)
    (global_dir / "config.toml").write_text('min_severity = "high"\n', encoding="utf-8")
    project = tmp_path / "project"
    project.mkdir()
    (project / ".agent-soc.toml").write_text('disable_rules = []\n', encoding="utf-8")
    monkeypatch.setenv("XDG_CONFIG_HOME", str(xdg))
    monkeypatch.chdir(project)

    policy = load_policy_with_preset("relaxed", project_dir=project)
    # Project/global config overrides relaxed preset.
    assert policy.min_severity == Severity.HIGH
    assert policy.disable_rules == set()
    assert policy.sources[0] == "preset:relaxed"
    assert str(global_dir / "config.toml") in policy.sources
    assert any(s.endswith(".agent-soc.toml") for s in policy.sources)


def test_no_config_ignores_discovery_but_keeps_preset(tmp_path, monkeypatch):
    from agent_soc.policy import load_policy_with_preset

    xdg = tmp_path / "xdg"
    global_dir = xdg / "agent-soc"
    global_dir.mkdir(parents=True)
    (global_dir / "config.toml").write_text('min_severity = "critical"\n', encoding="utf-8")
    project = tmp_path / "project"
    project.mkdir()
    (project / ".agent-soc.toml").write_text('min_severity = "critical"\n', encoding="utf-8")
    monkeypatch.setenv("XDG_CONFIG_HOME", str(xdg))
    monkeypatch.chdir(project)

    policy = load_policy_with_preset("relaxed", no_config=True, project_dir=project)
    assert policy.min_severity == Severity.MEDIUM
    assert policy.disable_rules == {"OUTBOUND_NETWORK"}
    assert policy.sources == ["preset:relaxed"]


def test_explicit_config_and_no_config_preserve_precedence_with_preset(tmp_path, monkeypatch):
    from agent_soc.policy import load_policy_with_preset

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

    policy = load_policy_with_preset("strict", config_path=explicit, no_config=True, project_dir=project)
    assert policy.min_severity == Severity.LOW
    assert policy.sources == ["preset:strict", str(explicit)]


def test_cli_policy_preset_invalid_choice(capsys):
    with pytest.raises(SystemExit) as exc:
        main(["scan", "--policy-preset", "nope"])
    assert exc.value.code == 2
    err = capsys.readouterr().err
    assert "invalid choice" in err
    assert "nope" in err
    assert "default" in err and "relaxed" in err and "strict" in err


def test_cli_policy_preset_default_matches_no_preset(tmp_path, monkeypatch, suspicious_fixture, capsys):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "xdg-empty"))
    rc_no = main(["scan", str(suspicious_fixture), "--format", "json", "--no-config"])
    out_no = json.loads(capsys.readouterr().out)
    rc_default = main(["scan", str(suspicious_fixture), "--format", "json", "--no-config", "--policy-preset", "default"])
    out_default = json.loads(capsys.readouterr().out)
    assert rc_no == rc_default
    assert out_no["findings"] == out_default["findings"]
    assert out_no["summary"] == out_default["summary"]


def test_cli_policy_preset_relaxed_applies_min_severity_and_disable(tmp_path, monkeypatch, suspicious_fixture, capsys):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "xdg-empty"))
    rc = main(["scan", str(suspicious_fixture), "--format", "json", "--no-config", "--policy-preset", "relaxed"])
    assert rc == 0
    report = json.loads(capsys.readouterr().out)
    rules = {f["rule"] for f in report["findings"]}
    severities = {f["severity"] for f in report["findings"]}
    assert "OUTBOUND_NETWORK" not in rules
    assert "info" not in severities
    assert "low" not in severities


def test_cli_policy_preset_strict_raises_selected_rules(tmp_path, monkeypatch, suspicious_fixture, capsys):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "xdg-empty"))
    rc = main(["scan", str(suspicious_fixture), "--format", "json", "--no-config", "--policy-preset", "strict"])
    assert rc == 0
    report = json.loads(capsys.readouterr().out)
    by_rule = {}
    for f in report["findings"]:
        by_rule.setdefault(f["rule"], set()).add(f["severity"])
    # Strict promotes these over built-in defaults.
    assert by_rule.get("OUTBOUND_NETWORK") == {"medium"}
    # At least one of the high-promoted rules should appear in suspicious fixture; check presence if emitted.
    for rule in ["SUDO_EXECUTION", "GIT_HISTORY_REWRITE", "WRITE_OUTSIDE_WORKSPACE", "TRUSTED_AUTOMATION_MODIFIED", "PERMISSION_WIDENING", "INSTRUCTION_FILE_MODIFIED"]:
        if rule in by_rule:
            assert by_rule[rule] <= {"high", "critical"}


def test_cli_config_overrides_preset(tmp_path, monkeypatch, suspicious_fixture, capsys):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "xdg-empty"))
    config = tmp_path / "policy.toml"
    # Override relaxed preset: re-enable OUTBOUND_NETWORK and lower min severity.
    config.write_text('min_severity = "info"\ndisable_rules = []\n', encoding="utf-8")
    rc = main(["scan", str(suspicious_fixture), "--format", "json", "--config", str(config), "--policy-preset", "relaxed"])
    assert rc == 0
    report = json.loads(capsys.readouterr().out)
    rules = {f["rule"] for f in report["findings"]}
    assert "OUTBOUND_NETWORK" in rules


def test_cli_no_config_with_preset_ignores_discovered(tmp_path, monkeypatch, suspicious_fixture, capsys):
    xdg = tmp_path / "xdg"
    global_dir = xdg / "agent-soc"
    global_dir.mkdir(parents=True)
    # Discovered config would disable DESTRUCTIVE_RM, but --no-config skips it.
    (global_dir / "config.toml").write_text('disable_rules = ["DESTRUCTIVE_RM"]\n', encoding="utf-8")
    project = tmp_path / "project"
    project.mkdir()
    monkeypatch.chdir(project)
    monkeypatch.setenv("XDG_CONFIG_HOME", str(xdg))

    rc = main(["scan", str(suspicious_fixture), "--format", "json", "--no-config", "--policy-preset", "strict"])
    assert rc == 0
    report = json.loads(capsys.readouterr().out)
    rules = {f["rule"] for f in report["findings"]}
    assert "DESTRUCTIVE_RM" in rules


def test_cli_min_severity_overrides_preset(tmp_path, monkeypatch, suspicious_fixture, capsys):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "xdg-empty"))
    # relaxed sets min_severity=medium; CLI --min-severity low should win.
    rc = main(["scan", str(suspicious_fixture), "--format", "json", "--no-config", "--policy-preset", "relaxed", "--min-severity", "low"])
    assert rc == 0
    report = json.loads(capsys.readouterr().out)
    severities = {f["severity"] for f in report["findings"]}
    assert "info" not in severities
    # low is allowed now (overrode preset's medium)
    # OUTBOUND_NETWORK is still disabled by preset (enablement adjustment remains)
    rules = {f["rule"] for f in report["findings"]}
    assert "OUTBOUND_NETWORK" not in rules


def test_cli_workspace_override_still_applies_with_preset(tmp_path, monkeypatch, suspicious_fixture, capsys):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "xdg-empty"))
    rc = main(["scan", str(suspicious_fixture), "--format", "json", "--no-config", "--policy-preset", "default", "--workspace", str(tmp_path)])
    assert rc == 0
    report = json.loads(capsys.readouterr().out)
    assert "summary" in report
