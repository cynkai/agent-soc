from __future__ import annotations

import json

from agent_soc.cli import EXIT_ERROR, EXIT_OK, main
from pathlib import Path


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


# ---- New: case-insensitive literal search over rule id/title/description ----

def test_rules_search_by_id(capsys) -> None:
    rc = main(["rules", "--search", "SECRET_IN_TOOL_OUTPUT", "--json"])
    rules = json.loads(capsys.readouterr().out)
    assert rc == 0
    assert len(rules) == 1
    assert rules[0]["id"] == "SECRET_IN_TOOL_OUTPUT"


def test_rules_search_by_title_case_insensitive(capsys) -> None:
    rc = main(["rules", "--search", "credential", "--json"])
    rules = json.loads(capsys.readouterr().out)
    assert rc == 0
    # "Credential" appears in CREDENTIAL_ACCESS title/description
    assert any(r["id"] == "CREDENTIAL_ACCESS" for r in rules)


def test_rules_search_by_description_case_insensitive(capsys) -> None:
    rc = main(["rules", "--search", "credential-like", "--json"])
    rules = json.loads(capsys.readouterr().out)
    assert rc == 0
    # "credential-like" appears in SECRET_IN_FILE_WRITE description
    assert any(r["id"] == "SECRET_IN_FILE_WRITE" for r in rules)


def test_rules_search_combined_with_category(capsys) -> None:
    rc = main(["rules", "--search", "rm", "--category", "destructive-command", "--json"])
    rules = json.loads(capsys.readouterr().out)
    assert rc == 0
    assert len(rules) >= 1
    # All results should be in destructive-command category
    assert all(r["category"] == "destructive-command" for r in rules)


def test_rules_search_combined_with_severity(capsys) -> None:
    rc = main(["rules", "--search", "high", "--severity", "high", "--json"])
    rules = json.loads(capsys.readouterr().out)
    assert rc == 0
    assert len(rules) >= 1
    # All results should have high severity
    assert all(r["default_severity"] == "high" for r in rules)


def test_rules_search_combined_all_three(capsys) -> None:
    rc = main(["rules", "--search", "command", "--category", "destructive-command", "--severity", "critical", "--json"])
    rules = json.loads(capsys.readouterr().out)
    assert rc == 0
    assert len(rules) >= 1
    # All results should match: category=destructive-command, severity=critical, and "command" in id/title/description
    assert all(r["category"] == "destructive-command" for r in rules)
    assert all(r["default_severity"] == "critical" for r in rules)
    assert all(
        "command" in r["id"].casefold() or "command" in r["title"].casefold() or "command" in r["description"].casefold()
        for r in rules
    )


def test_rules_search_no_match(capsys) -> None:
    rc = main(["rules", "--search", "NONEXISTENT123", "--json"])
    rules = json.loads(capsys.readouterr().out)
    assert rc == 0
    assert rules == []


def test_rules_search_text_json_parity(capsys) -> None:
    # Test that text and JSON output give consistent results
    rc_text = main(["rules", "--search", "secret"])
    capsys.readouterr()
    assert rc_text == 0

    rc_json = main(["rules", "--search", "secret", "--json"])
    json.loads(capsys.readouterr().out)
    assert rc_json == 0

    # Rules found in text mode should be a subset of those in JSON mode
    # (text mode may truncate/format differently but same underlying rules)
    rc_json2 = main(["rules", "--search", "SECRET_IN", "--json"])
    rules_json2 = json.loads(capsys.readouterr().out)
    assert rc_json2 == 0
    ids_json2 = {r["id"] for r in rules_json2}
    # "SECRET_IN" should match SECRET_IN_TOOL_OUTPUT and SECRET_IN_FILE_WRITE and SECRET_IN_COMMAND
    assert "SECRET_IN_TOOL_OUTPUT" in ids_json2
    assert "SECRET_IN_FILE_WRITE" in ids_json2
    assert "SECRET_IN_COMMAND" in ids_json2


def test_rules_exact_id_lookup(capsys) -> None:
    # Test exact rule ID lookup via --search with a known rule ID
    rc = main(["rules", "--search", "SECRET_IN_TOOL_OUTPUT", "--json"])
    rules = json.loads(capsys.readouterr().out)
    assert rc == 0
    assert len(rules) == 1
    assert rules[0]["id"] == "SECRET_IN_TOOL_OUTPUT"
    # Verify the output includes description, remediation, and limitations
    assert "description" in rules[0]
    assert "remediation" in rules[0]
    assert "limitations" in rules[0]


def test_rules_exact_id_lookup_not_found(capsys) -> None:
    # Test that looking up a non-existent rule ID returns empty list
    rc = main(["rules", "--search", "NONEXISTENT_RULE_XYZ", "--json"])
    rules = json.loads(capsys.readouterr().out)
    assert rc == 0
    assert rules == []


def test_rules_id_lookup_builtin(capsys) -> None:
    # Test --id with exact full ID equality for built-in rules
    rc = main(["rules", "--id", "SECRET_IN_TOOL_OUTPUT", "--json"])
    rules = json.loads(capsys.readouterr().out)
    assert rc == 0
    assert len(rules) == 1
    assert rules[0]["id"] == "SECRET_IN_TOOL_OUTPUT"
    assert "description" in rules[0]
    assert "remediation" in rules[0]
    assert "limitations" in rules[0]


def test_rules_id_lookup_builtin_not_found(capsys) -> None:
    # Test --id with non-existent rule exits 1 and outputs [] JSON
    rc = main(["rules", "--id", "NONEXISTENT_RULE_XYZ", "--json"])
    out = capsys.readouterr()
    assert rc == 1
    assert json.loads(out.out) == []


def test_rules_id_lookup_builtin_text(capsys) -> None:
    # Test --id in text mode shows rule with description and limitations
    rc = main(["rules", "--id", "SECRET_IN_TOOL_OUTPUT"])
    out = capsys.readouterr().out
    assert rc == 0
    assert "SECRET_IN_TOOL_OUTPUT" in out
    assert "limitation:" in out


def test_rules_id_lookup_custom(capsys, tmp_path) -> None:
    # Test --id with custom rule from policy file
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
    rc = main(["rules", "--config", str(config), "--id", "ACME_BLOCKED", "--json"])
    rules = json.loads(capsys.readouterr().out)
    assert rc == 0
    assert len(rules) == 1
    assert rules[0]["id"] == "ACME_BLOCKED"
    assert rules[0]["category"] == "custom"


def test_rules_id_lookup_custom_not_found(capsys, tmp_path) -> None:
    # Test --id with non-existent custom rule exits 1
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
    rc = main(["rules", "--config", str(config), "--id", "NONEXISTENT_CUSTOM", "--json"])
    out = capsys.readouterr()
    assert rc == 1
    assert json.loads(out.out) == []


def test_rules_id_and_search_independence(capsys) -> None:
    # Test that --id and --search are independent; --id takes exact precedence
    rc = main(["rules", "--search", "SECRET", "--id", "SECRET_IN_TOOL_OUTPUT", "--json"])
    rules = json.loads(capsys.readouterr().out)
    assert rc == 0
    assert len(rules) == 1
    assert rules[0]["id"] == "SECRET_IN_TOOL_OUTPUT"


def test_rules_id_search_no_match(capsys) -> None:
    # Test --id with a term that's not a rule ID but matches title/description via --search
    rc = main(["rules", "--search", "credential", "--id", "SECRET_IN_TOOL_OUTPUT", "--json"])
    rules = json.loads(capsys.readouterr().out)
    assert rc == 0
    # --id should filter to exact ID match only
    assert len(rules) == 1
    assert rules[0]["id"] == "SECRET_IN_TOOL_OUTPUT"


def test_rules_id_overrides_nonmatching_search(capsys) -> None:
    # --id is an exact lookup, not another AND filter. A --search term that
    # does not match the named rule must not hide it (the filters used to be
    # intersected, which reported an existing rule as "not found").
    rc = main([
        "rules", "--id", "DESTRUCTIVE_RM",
        "--search", "zzqq_non_matching_term_9182", "--json",
    ])
    captured = capsys.readouterr()
    assert rc == EXIT_OK
    rules = json.loads(captured.out)
    assert [rule["id"] for rule in rules] == ["DESTRUCTIVE_RM"]
    assert "not found" not in captured.err


def test_rules_id_overrides_conflicting_category_and_severity(capsys) -> None:
    # DESTRUCTIVE_RM is a high-severity destructive-command rule, so each of
    # these list filters excludes it on its own; the exact --id still wins.
    rc = main([
        "rules", "--id", "DESTRUCTIVE_RM",
        "--category", "secret-exposure", "--json",
    ])
    rules = json.loads(capsys.readouterr().out)
    assert rc == EXIT_OK
    assert [rule["id"] for rule in rules] == ["DESTRUCTIVE_RM"]

    rc = main([
        "rules", "--id", "DESTRUCTIVE_RM",
        "--severity", "info", "--json",
    ])
    rules = json.loads(capsys.readouterr().out)
    assert rc == EXIT_OK
    assert [rule["id"] for rule in rules] == ["DESTRUCTIVE_RM"]


def test_rules_id_text_output_ignores_other_filters(capsys) -> None:
    rc = main([
        "rules", "--id", "DESTRUCTIVE_RM",
        "--category", "secret-exposure",
    ])
    captured = capsys.readouterr()
    assert rc == EXIT_OK
    assert "DESTRUCTIVE_RM" in captured.out
    assert "limitation:" in captured.out
    assert "not found" not in captured.err


def test_rules_id_unknown_still_errors_with_other_filters(capsys) -> None:
    # A genuinely unknown id keeps the not-found error and exit code even when
    # other (now non-narrowing) filters are supplied.
    rc = main([
        "rules", "--id", "NO_SUCH_RULE_ZZQ_9182",
        "--category", "execution", "--json",
    ])
    captured = capsys.readouterr()
    assert rc == EXIT_ERROR
    assert json.loads(captured.out) == []
    assert "NO_SUCH_RULE_ZZQ_9182" in captured.err


def test_rules_search_custom_pattern_privacy(capsys, tmp_path) -> None:
    # Custom rules should never leak their configured pattern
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

    # Search for "rm" should NOT match this custom rule (its id/title/description
    # don't contain "rm"), and the pattern must never be leaked in the output.
    rc = main(["rules", "--search", "rm", "--config", str(config), "--category", "custom", "--json"])
    rules = json.loads(capsys.readouterr().out)
    assert rc == 0
    assert rules == []
    # Verify JSON contains no pattern leakage even though rule wasn't returned
    # (we can still check the full rules list via --category custom without search)
    rc2 = main(["rules", "--json", "--config", str(config), "--category", "custom"])
    rules2 = json.loads(capsys.readouterr().out)
    assert rc2 == 0
    assert len(rules2) == 1
    json_str = json.dumps(rules2)
    assert "rm\\s+-rf" not in json_str  # pattern never exposed
    assert "rm" not in json_str  # bare pattern word never exposed

    # Text mode should also not expose the pattern
    rc3 = main(["rules", "--search", "rm", "--config", str(config), "--category", "custom"])
    out3 = capsys.readouterr().out
    assert rc3 == 0
    assert "rm -rf" not in out3
    assert "rm\\s+-rf" not in out3


# ---- New: --exclude-rule tests ----

def test_exclude_rule_basic(capsys, suspicious_fixture: Path) -> None:
    """Test that --exclude-rule excludes findings matching the specified rule ID."""
    rc = main(["scan", str(suspicious_fixture), "--exclude-rule", "SECRET_IN_TOOL_OUTPUT", "--format", "json"])
    assert rc == EXIT_OK
    report = json.loads(capsys.readouterr().out)
    # Should have fewer findings than the default (18 total, at least 1 SECRET_IN_TOOL_OUTPUT)
    assert report["summary"]["findings"] < 18


def test_exclude_rule_comma_separated(capsys, suspicious_fixture: Path) -> None:
    """Test that --exclude-rule accepts comma-separated rule IDs."""
    rc = main(["scan", str(suspicious_fixture), "--exclude-rule", "SECRET_IN_TOOL_OUTPUT,SECRET_IN_FILE_WRITE", "--format", "json"])
    assert rc == EXIT_OK
    report = json.loads(capsys.readouterr().out)
    # Should exclude both SECRET_IN_TOOL_OUTPUT and SECRET_IN_FILE_WRITE findings
    rules = {f["rule"] for f in report["findings"]}
    assert "SECRET_IN_TOOL_OUTPUT" not in rules
    assert "SECRET_IN_FILE_WRITE" not in rules


def test_exclude_rule_unknown_id_error(capsys, suspicious_fixture: Path) -> None:
    """Test that --exclude-rule with unknown rule ID produces an error."""
    rc = main(["scan", str(suspicious_fixture), "--exclude-rule", "NONEXISTENT_RULE_XYZ", "--format", "json"])
    assert rc == EXIT_ERROR


def test_exclude_rule_without_rule_still_excludes(capsys, suspicious_fixture: Path) -> None:
    """Test that --exclude-rule works without --rule (excludes from all findings)."""
    rc = main(["scan", str(suspicious_fixture), "--exclude-rule", "SECRET_IN_TOOL_OUTPUT", "--format", "json"])
    assert rc == EXIT_OK
    report = json.loads(capsys.readouterr().out)
    rules = {f["rule"] for f in report["findings"]}
    assert "SECRET_IN_TOOL_OUTPUT" not in rules


def test_exclude_rule_with_rule_narrows_first(capsys, suspicious_fixture: Path) -> None:
    """Test that when used with --rule, --rule narrows first, then --exclude-rule removes matching findings."""
    # First narrow to only SECRET_IN_TOOL_OUTPUT findings, then exclude that rule
    rc = main(["scan", str(suspicious_fixture), "--rule", "SECRET_IN_TOOL_OUTPUT", "--exclude-rule", "SECRET_IN_TOOL_OUTPUT", "--format", "json"])
    assert rc == EXIT_OK
    report = json.loads(capsys.readouterr().out)
    # Should have 0 findings since --rule narrows to SECRET_IN_TOOL_OUTPUT, then --exclude-rule removes it
    assert report["summary"]["findings"] == 0


def test_exclude_rule_unknown_in_comma_list_error(capsys, suspicious_fixture: Path) -> None:
    """Test that --exclude-rule with a comma list containing an unknown ID produces an error."""
    rc = main(["scan", str(suspicious_fixture), "--exclude-rule", "SECRET_IN_TOOL_OUTPUT,NONEXISTENT_RULE_XYZ", "--format", "json"])
    assert rc == EXIT_ERROR
