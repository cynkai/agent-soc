from __future__ import annotations

import json

from agent_soc.cli import EXIT_ERROR, main


def test_rules_default_unchanged(capsys) -> None:
    rc = main(["rules"])
    out = capsys.readouterr().out
    assert rc == 0
    assert "SECRET_IN_TOOL_OUTPUT" in out
    assert "limitation:" in out

    rc = main(["rules", "--json"])
    rules = json.loads(capsys.readouterr().out)
    assert rc == 0
    assert isinstance(rules, list)
    assert any(r["id"] == "SECRET_IN_TOOL_OUTPUT" for r in rules)
    # no pattern leakage / expected keys
    assert all("pattern" not in r for r in rules)


def test_rules_category_filter_text_and_json(capsys) -> None:
    rc = main(["rules", "--category", "secret-exposure"])
    out = capsys.readouterr().out
    assert rc == 0
    assert "SECRET_IN_TOOL_OUTPUT" in out
    # a rule from another category should not appear
    assert "REMOTE_CODE_EXECUTION" not in out

    rc = main(["rules", "--json", "--category", "secret-exposure"])
    rules = json.loads(capsys.readouterr().out)
    assert rc == 0
    assert rules
    assert all(r["category"] == "secret-exposure" for r in rules)
    ids = {r["id"] for r in rules}
    assert "SECRET_IN_TOOL_OUTPUT" in ids
    assert "REMOTE_CODE_EXECUTION" not in ids


def test_rules_severity_filter_text_and_json(capsys) -> None:
    rc = main(["rules", "--severity", "critical"])
    out = capsys.readouterr().out
    assert rc == 0
    assert "[critical]" in out.lower()
    assert "[low]" not in out.lower()
    assert "REMOTE_CODE_EXECUTION" in out

    rc = main(["rules", "--json", "--severity", "critical"])
    rules = json.loads(capsys.readouterr().out)
    assert rc == 0
    assert rules
    assert all(r["default_severity"] == "critical" for r in rules)
    assert all(r["id"] != "GIT_HISTORY_REWRITE" for r in rules)


def test_rules_category_and_severity_filters_combine(capsys, tmp_path) -> None:
    rc = main(["rules", "--json", "--category", "destructive-command", "--severity", "critical"])
    rules = json.loads(capsys.readouterr().out)
    assert rc == 0
    assert rules
    assert all(r["category"] == "destructive-command" for r in rules)
    assert all(r["default_severity"] == "critical" for r in rules)
    ids = {r["id"] for r in rules}
    assert "REMOTE_CODE_EXECUTION" in ids
    # medium destructive rule should be excluded by severity filter
    assert "GIT_HISTORY_REWRITE" not in ids


def test_rules_invalid_filters(capsys) -> None:
    import pytest

    with pytest.raises(SystemExit) as exc:
        main(["rules", "--category", "nope"])
    assert exc.value.code == 2
    err = capsys.readouterr()
    assert "invalid choice" in err.err.lower()
    assert "nope" in err.err

    with pytest.raises(SystemExit) as exc:
        main(["rules", "--severity", "urgent"])
    assert exc.value.code == 2
    err = capsys.readouterr()
    assert "invalid choice" in err.err.lower()
    assert "urgent" in err.err


def test_rules_filters_custom_parity_and_no_pattern_leakage(capsys, tmp_path) -> None:
    config = tmp_path / "policy.toml"
    config.write_text(
        """
[[custom_rules]]
id = "ACME_BLOCKED"
title = "Blocked command"
severity = "high"
target = "command"
pattern = "rm\\\\s+-rf"
remediation = "Do not do this."
""".strip()
        + "\n",
        encoding="utf-8",
    )

    # custom rule appears by default and under custom category
    rc = main(["rules", "--json", "--config", str(config), "--category", "custom"])
    rules = json.loads(capsys.readouterr().out)
    assert rc == 0
    assert len(rules) == 1
    r = rules[0]
    assert r["id"] == "ACME_BLOCKED"
    assert r["category"] == "custom"
    assert r["default_severity"] == "high"
    assert "pattern" not in r
    assert "rm" not in json.dumps(r)  # no pattern leakage

    # severity filter matches custom rule
    rc = main(["rules", "--json", "--config", str(config), "--severity", "high"])
    rules = json.loads(capsys.readouterr().out)
    assert rc == 0
    assert any(item["id"] == "ACME_BLOCKED" for item in rules)
    assert all(item["default_severity"] == "high" for item in rules)
    assert "rm\\s+-rf" not in json.dumps(rules)

    # category filter excludes custom rule when not custom
    rc = main(["rules", "--json", "--config", str(config), "--category", "secret-exposure"])
    rules = json.loads(capsys.readouterr().out)
    assert rc == 0
    assert all(item["category"] == "secret-exposure" for item in rules)
    assert all(item["id"] != "ACME_BLOCKED" for item in rules)

    # text mode shows custom rule and not pattern
    rc = main(["rules", "--config", str(config), "--category", "custom"])
    out = capsys.readouterr().out
    assert rc == 0
    assert "ACME_BLOCKED" in out
    assert "(custom)" in out
    assert "rm -rf" not in out
    assert "rm\\s+-rf" not in out
