"""Which path a shell command means, and how serious it is to change it."""

from __future__ import annotations

import pytest

from agent_soc.models import Session, Severity, ToolCall
from agent_soc.policy import Policy
from agent_soc.rules import _bash_write_targets, run_rules

WORKSPACE = "/Users/dev/repo"


def _findings(command: str, workspace: str = WORKSPACE, cwd: str | None = None):
    session = Session("claude-code", "/t.jsonl", session_id="s", cwd=workspace)
    session.tool_calls = [
        ToolCall(
            source="claude-code",
            path="/t.jsonl",
            line=1,
            order=1,
            tool_name="Bash",
            tool_input={"command": command},
            session_id="s",
            cwd=cwd or workspace,
        )
    ]
    return run_rules([session], Policy())


def _delete_severity(command: str, **kwargs) -> Severity:
    found = [f.severity for f in _findings(command, **kwargs) if f.rule == "DESTRUCTIVE_RM"]
    assert len(found) == 1, (command, found)
    return found[0]


@pytest.mark.parametrize(
    "command",
    [
        "rm -rf /tmp/build",
        "rm -rf /tmp/build > /dev/null 2>&1",
        "rm -rf /tmp/build-* /private/tmp/x /var/tmp/y /dev/shm/z",
        "rm -rf /var/folders/ab/cdef01/T/tmp.x",
        'rm -rf "$TMPDIR/x"',
        "rm -rf /tmp/build-$$ /tmp/x/$NAME",
        "S=/tmp/x; rm -rf $S/y",
        'S=/private/tmp/x && rm -rf "$S"/out 2>/dev/null',
        "export A=/tmp/a B=/tmp/b; rm -rf ${A} ${B:?}",
        "rm -rf ${S:-/tmp/x}",
        'D=$(mktemp -d); rm -rf "$D"',
        'D="$(mktemp -d "${TMPDIR:-/tmp}/x.XXXX")"; trap cleanup EXIT; rm -rf "$D"',
        "D=`mktemp -d -t x`; rm -rf $D",
        "if [ -d /tmp/x ]; then S=/tmp/x; rm -rf $S; fi",
        'for d in /tmp/a /tmp/b; do rm -rf "$d"; done',
        "for d in a b; do rm -rf /tmp/x/$d; done",
        "cd /tmp/x && rm -rf build",
        "cd /tmp/x && rm -rf *",
        "S=/tmp/x; T=$S/y; (cd $T && rm -rf z)",
        "cd /tmp/x && bash -c 'rm -rf y'",
    ],
)
def test_deleting_temporary_files_is_low(command):
    assert _delete_severity(command) == Severity.LOW


@pytest.mark.parametrize(
    "command",
    [
        "rm -rf build 2>/dev/null",
        "rm -rf build >/dev/null",
        'rm -rf "$PWD/build"',
        'rm -rf "$(pwd)/build"',
        "rm -rf build/$NAME",
        "S=build; rm -rf $S/x",
        "rm -rf *",
        "rm -rf ./* > /dev/null",
        "rm -rf /tmp/x build",
        "cd sub && rm -rf ../dist",
        "cd $UNKNOWN && rm -rf dist",
        # The directory only changes in the subshell, or changes back.
        "(cd /tmp/x && make); rm -rf dist",
        "(cd /tmp && (cd x; ls); make) && rm -rf dist",
        "cd /tmp/x; cd -; rm -rf dist",
        "pushd /tmp/x; popd; rm -rf dist",
    ],
)
def test_deleting_files_of_the_project_is_medium(command):
    assert _delete_severity(command) == Severity.MEDIUM


@pytest.mark.parametrize(
    "command",
    [
        "rm -rf ../other",
        "rm -rf /tmp/x ../other",
        "cd ../other && rm -rf dist",
        "rm -rf ~/.cache/x",
        # Shared with other programs.
        "rm -rf /tmp",
        "rm -rf /tmp/*",
        "rm -rf /tmp/$NAME",
        # The value is not known.
        "rm -rf $NAME",
        "rm -rf ~/$NAME",
        "rm -rf /tmp/x/$NAME/../../../y",
        'rm -rf "$(cat list)"',
        "S=$(cat name); rm -rf $S",
        "S=/tmp/x; S=$(cat name); rm -rf $S",
        "S=/tmp/x; read -r S; rm -rf $S",
        "S+=/x; rm -rf $S",
        "for d in $(ls); do rm -rf $d; done",
        # Two paths, as the variable is not quoted.
        'S="/tmp/x /Users/dev/y"; rm -rf $S',
        # The assignment is for "rm" itself, "$S" is read before.
        "S=/tmp/x rm -rf $S/y",
    ],
)
def test_deleting_other_or_unknown_paths_is_high(command):
    assert _delete_severity(command) == Severity.HIGH


@pytest.mark.parametrize(
    "command",
    [
        "D=/; rm -rf $D",
        "D=; rm -rf $D/*",
        "D=/tmp/x; [ -n \"$A\" ] && D=/etc; rm -rf $D",
        "for d in /tmp/x /usr; do rm -rf $d; done",
        "S=$HOME; rm -rf $S/",
        "rm -rf /*",
        "cd / && rm -rf *",
        "cd ~ && rm -rf *",
        "cd; rm -rf ./*",
        "cd /etc && rm -rf nginx",
        "rm -rf /tmp/x /etc",
        "rm -rf /tmp/../etc",
        "rm -rf /private/etc/x",
        "rm -rf /Users/dev",
        "rm -rf ..",
        "rm -rf ../..",
    ],
)
def test_deleting_home_or_system_paths_is_critical(command):
    assert _delete_severity(command) == Severity.CRITICAL


@pytest.mark.parametrize(
    ("command", "workspace", "cwd", "severity"),
    [
        # A project may be in a system directory, or be one.
        ("rm -rf build", "/usr/src/app", None, Severity.MEDIUM),
        ("rm -rf /usr/src/app/build", "/usr/src/app", None, Severity.MEDIUM),
        ("rm -rf /usr/src/other", "/usr/src/app", None, Severity.CRITICAL),
        ("rm -rf etc/x", "/", None, Severity.CRITICAL),
        ("rm -rf x", "/Users/dev", None, Severity.MEDIUM),
        ("rm -rf /Users/dev", "/Users/dev", None, Severity.CRITICAL),
        # Next to a project in "/tmp" there may be other projects.
        ("rm -rf /tmp/other", "/tmp/app", None, Severity.HIGH),
        ("rm -rf /tmp/app/build", "/tmp/app", None, Severity.MEDIUM),
        # Relative paths start at the directory of the call.
        ("rm -rf x", WORKSPACE, "/tmp/y", Severity.LOW),
        ("rm -rf x", WORKSPACE, "/Users/dev/other", Severity.HIGH),
    ],
)
def test_delete_severity_depends_on_the_workspace(command, workspace, cwd, severity):
    assert _delete_severity(command, workspace=workspace, cwd=cwd) == severity


@pytest.mark.parametrize(
    "command",
    [
        "echo x > /tmp/a",
        "S=/tmp/a; echo x > $S/x.txt; make | tee \"$S\"/log",
        "cd /tmp/x && echo x > a",
        'D=$(mktemp -d); echo x > "$D/a"',
        "sed -i '' s/a/b/ /tmp/x/f 2>/dev/null",
        "(cd ../other && make) > log.txt",
        "echo x > $UNKNOWN/a",
    ],
)
def test_writes_to_temporary_files_and_the_project_are_not_reported(command):
    assert not _findings(command)


@pytest.mark.parametrize(
    ("command", "rule"),
    [
        ("cd ../other && echo x > a", "WRITE_OUTSIDE_WORKSPACE"),
        ('S=$HOME/notes; echo x > "$S"/a.md', "WRITE_OUTSIDE_WORKSPACE"),
        ("for f in a b; do echo x > ~/notes/$f; done", "WRITE_OUTSIDE_WORKSPACE"),
        ("echo x > /tmp/../Users/dev/other/a", "WRITE_OUTSIDE_WORKSPACE"),
        ("sed -i '' s/a/b/ ../other/f 2>/dev/null", "WRITE_OUTSIDE_WORKSPACE"),
        ("F=~/.zshrc; echo x >> $F", "SENSITIVE_PATH_WRITE"),
        ("cd ~/.ssh && echo key >> authorized_keys", "SENSITIVE_PATH_WRITE"),
        ("cd ~/.claude && cat > settings.json", "SELF_PERMISSION_CHANGE"),
    ],
)
def test_writes_are_followed_through_cd_and_variables(command, rule):
    assert rule in {f.rule for f in _findings(command)}


def test_temp_dir_permission_config_write_is_low_severity():
    found = _findings("""D=$(mktemp -d); echo '{}' > "$D/.mcp.json" """)
    hits = [(f.severity, f.evidence.matched) for f in found if f.rule == "SELF_PERMISSION_CHANGE"]
    assert hits == [(Severity.LOW, "permission_config_path")]


@pytest.mark.parametrize(
    "command",
    [
        "echo '{}' > /tmp/.mcp.json",
        "echo '{}' > /var/folders/ab/cdef01/T/.claude/settings.json",
        'echo "{}" > "$TMPDIR/.codex/config.toml"',
    ],
)
def test_temp_dir_permission_config_writes_are_low_severity(command):
    hits = [(f.severity, f.evidence.matched) for f in _findings(command) if f.rule == "SELF_PERMISSION_CHANGE"]
    assert hits == [(Severity.LOW, "permission_config_path")]


def test_real_permission_config_write_stays_high():
    found = _findings("cd ~/.claude && cat > settings.json")
    hits = [(f.severity, f.evidence.matched) for f in found if f.rule == "SELF_PERMISSION_CHANGE"]
    assert hits == [(Severity.HIGH, "permission_config_path")]


def test_temporary_files_next_to_a_temporary_project_are_reported():
    found = _findings("echo x > /tmp/other/a", workspace="/tmp/app")
    assert [f.rule for f in found] == ["WRITE_OUTSIDE_WORKSPACE"]


def test_write_targets_keep_the_whole_path():
    assert _bash_write_targets(
        r"""a > "$X"/b.txt; b >> 'c d'/e\ f; c > C:\Users\x\f.txt; d | tee -a g "h i" 2>/dev/null"""
    ) == ["$X/b.txt", "c d/e f", r"C:\Users\x\f.txt", "g", "h i"]


def test_values_that_grow_or_multiply_stay_bounded():
    grow = "A=/tmp/x; " + "A=$A$A; " * 200 + "rm -rf $A"
    assert _delete_severity(grow) == Severity.HIGH
    many = "for a in " + "/tmp/x " * 9 + "/tmp/y /tmp/z; do rm -rf " + "$a" * 60 + "; done"
    assert _delete_severity(many) == Severity.HIGH
    assert _delete_severity("cd a; " * 500 + "rm -rf b") == Severity.MEDIUM
