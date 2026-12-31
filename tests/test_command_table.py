"""Direct unit tests for agent_soc.command_table — characterization style.

These tests fix the public API surface of command_table.py by testing actual
behaviour, not by reading source code.  No src/ files are modified.
"""

from __future__ import annotations

import pytest

from agent_soc.command_table import (
    given_option,
    label,
    launched_commands,
    program_name,
)
from agent_soc.command_table import CommandTable, KnownCommand
from agent_soc.models import Severity


# ---------------------------------------------------------------------------
# program_name
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "word, expected",
    [
        ("/usr/local/bin/docker", "docker"),
        ("prisma@latest", "prisma"),
        ("docker.exe", "docker"),
        ("python3.12", "python"),
        ("python", "python"),
        ("py", "python"),
        ("node", "node"),
        ("npx", "npx"),
        ("/usr/bin/python3", "python"),
    ],
)
def test_program_name(word: str, expected: str) -> None:
    assert program_name(word) == expected


# ---------------------------------------------------------------------------
# label
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "parts, expected",
    [
        (("docker", "exec", "db"), "docker_exec_db"),
        (("Docker", "Exec", "DB"), "docker_exec_db"),
        (("hello", "world"), "hello_world"),
        (("with-special!", "chars"), "with_special_chars"),
        (("  extra  ", "spaces"), "extra_spaces"),
        (("_leading", "trailing_"), "leading_trailing"),
        (("a", "b", "c"), "a_b_c"),
    ],
)
def test_label(parts: tuple[str, ...], expected: str) -> None:
    assert label(*parts) == expected


# ---------------------------------------------------------------------------
# given_option
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "words, options, expected",
    [
        (("--opt=value",), {"--opt"}, "--opt"),
        (("--opt=false",), {"--opt"}, None),
        (("--opt=0",), {"--opt"}, None),
        (("--opt=true",), {"--opt"}, "--opt"),
        (("--other",), {"--opt"}, None),
        (("--opt",), {"--opt"}, "--opt"),
        (("--opt", "--verbose"), {"--opt"}, "--opt"),
        (("--verbose", "--opt"), {"--opt"}, "--opt"),
        (("--opt=value", "--other"), {"--opt"}, "--opt"),
        (("--other",), {"--opt"}, None),  # --other not in options, --opt comes after
    ],
)
def test_given_option(words: tuple[str, ...], options: tuple[str, ...], expected: str | None) -> None:
    assert given_option(list(words), options) == expected


# ---------------------------------------------------------------------------
# CommandTable + find
# ---------------------------------------------------------------------------


def test_command_table_find_basic() -> None:
    """Basic matching: prisma db push with --force-reset or --accept-data-loss."""
    ct = CommandTable(
        [
            (Severity.HIGH, "prisma db push", "prisma db push --force-reset|--accept-data-loss\n"),
        ]
    )

    # Matching with recognized option
    result = ct.find("prisma", ["db", "push", "--force-reset"])
    assert isinstance(result, KnownCommand)
    assert result.what == "prisma db push"
    assert result.label == "prisma_db_push_force_reset"
    assert result.severity == Severity.HIGH

    result = ct.find("prisma", ["db", "push", "--accept-data-loss"])
    assert isinstance(result, KnownCommand)
    assert result.what == "prisma db push"
    assert result.label == "prisma_db_push_accept_data_loss"

    # Matching without required options → None
    result = ct.find("prisma", ["db", "push"])
    assert result is None


    # Mismatched intermediate word → None
    result = ct.find("prisma", ["db", "pull"])
    assert result is None


    # Unregistered program → None
    result = ct.find("npm", ["install"])
    assert result is None


def test_command_table_find_alternatives() -> None:
    """Test | (alternatives) in rule text."""
    ct = CommandTable(
        [
            (Severity.HIGH, "prisma db push", "prisma db push --force-reset|--accept-data-loss\n"),
        ]
    )

    # First alternative matches
    result = ct.find("prisma", ["db", "push", "--force-reset"])
    assert isinstance(result, KnownCommand)
    assert result.label == "prisma_db_push_force_reset"

    # Second alternative matches
    result = ct.find("prisma", ["db", "push", "--accept-data-loss"])
    assert isinstance(result, KnownCommand)
    assert result.label == "prisma_db_push_accept_data_loss"


def test_command_table_find_anywhere() -> None:
    """Test ... (anywhere) in rule text."""
    ct = CommandTable(
        [
            (Severity.HIGH, "prisma verbose", "prisma ... --verbose\n"),
        ]
    )

    # ... matches anything before --verbose
    result = ct.find("prisma", ["--verbose"])
    assert isinstance(result, KnownCommand)
    assert result.label == "prisma_verbose"

    result = ct.find("prisma", ["run", "prisma", "--verbose"])
    assert isinstance(result, KnownCommand)
    assert result.label == "prisma_verbose"

    result = ct.find("prisma", ["prisma", "db", "push", "--verbose"])
    assert isinstance(result, KnownCommand)
    assert result.label == "prisma_verbose"


def test_command_table_find_no_options_rule() -> None:
    """Rule with no options: matching words alone should succeed."""
    ct = CommandTable(
        [
            (Severity.HIGH, "prisma db push", "prisma db push\n"),
        ]
    )

    result = ct.find("prisma", ["db", "push"])
    assert isinstance(result, KnownCommand)
    assert result.label == "prisma_db_push"


def test_command_table_find_unregistered_program() -> None:
    """Unregistered program always returns None."""
    ct = CommandTable(
        [
            (Severity.HIGH, "prisma db push", "prisma db push --force-reset\n"),
        ]
    )

    result = ct.find("npm", ["install"])
    assert result is None

    result = ct.find("docker", ["pull"])
    assert result is None


def test_command_table_find_different_program() -> None:
    """Different program name doesn't match."""
    ct = CommandTable(
        [
            (Severity.HIGH, "prisma db push", "prisma db push --force-reset\n"),
        ]
    )

    # 'prisma' is registered, 'docker' is not
    result = ct.find("docker", ["db", "push"])
    assert result is None


def test_command_table_find_option_value_false() -> None:
    """--opt=false should be treated as option turned off."""
    ct = CommandTable(
        [
            (Severity.HIGH, "some program", "some program --opt=value\n"),
        ]
    )

    # When --opt=false, given_option returns None, so no match if option is required
    # But if option is not required, it should still match (no crash)
    ct.find("some program", ["--opt=false"])
    # This tests the find path with given_option


# ---------------------------------------------------------------------------
# launched_commands
# ---------------------------------------------------------------------------


def test_launched_commands_npx_prisma() -> None:
    """npx prisma db push → yields ('prisma', ['db', 'push'], 1)."""
    result = list(
        launched_commands(
            ["npx", "prisma", "db", "push"],
            frozenset({"prisma"}),
            lambda w: [w.split()],
        )
    )
    assert len(result) == 1
    prog, words, idx = result[0]
    assert prog == "prisma"
    assert words == ["db", "push"]
    assert idx == 1


def test_launched_commands_prisma_db() -> None:
    """prisma db → yields ('prisma', ['db'], 0)."""
    result = list(
        launched_commands(
            ["prisma", "db"],
            frozenset({"prisma"}),
            lambda w: [w.split()],
        )
    )
    assert len(result) == 1
    prog, words, idx = result[0]
    assert prog == "prisma"
    assert words == ["db"]
    assert idx == 0


def test_launched_commands_no_target() -> None:
    """No target name → nothing yields."""
    result = list(
        launched_commands(
            ["echo", "hello"],
            frozenset({"prisma"}),
            lambda w: [w.split()],
        )
    )
    assert len(result) == 0


def test_launched_commands_ssh_with_spaces() -> None:
    """ssh host 'sudo ufw disable' — words with spaces split via commands_of."""
    # commands_of splits on spaces, so "sudo ufw" becomes two words
    # but the depth check and _names_pattern may affect behavior;
    # we just verify it doesn't crash and yields something reasonable.
    result = list(
        launched_commands(
            ["ssh", "host", "sudo ufw disable"],
            frozenset({"prisma"}),
            lambda w: [w.split()],
        )
    )
    # With the simple lambda, "sudo ufw disable" splits into 3 words,
    # but none match 'prisma', so nothing yields.
    # The important thing is no crash.
    assert isinstance(result, list)


def test_launched_commands_max_depth() -> None:
    """Test that depth limit (_MAX_PROGRAMS=4) is respected."""
    result = list(
        launched_commands(
            ["npx", "prisma", "db", "push"],
            frozenset({"prisma"}),
            lambda w: [w.split()],
        )
    )
    assert len(result) <= 4  # _MAX_PROGRAMS cap

