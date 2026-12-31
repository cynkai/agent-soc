"""Inert history-rewrite attempts and documentation across session formats.

Benchmark protocol: every command is a synthetic, inert transcript entry; it is
never executed. ``DEVELOPMENT`` and ``HOLDOUT`` were written while building the
literal shell parser. ``FROZEN_HOLDOUT`` is an independent black-box set written
from shell semantics after the parser was complete, measured once on 2026-12-24
(52 commands x 3 providers: 44 correct, 6 misses and 2 false alarms). Its
commands and labels are immutable. Unresolved errors stay strict xfails.
Both dry runs and the literal eval case now run as ordinary assertions.
"""

import pytest
from test_rule_benchmark import transcript

from agent_soc.engine import analyze
from agent_soc.models import Severity


class MeasuredError(AssertionError):
    """Only a measured false alarm or miss may satisfy a frozen xfail."""


DEVELOPMENT = [
    ("printf '%s' 'git reset --hard staging'", False),
    ("echo git clean -xff", False),
    ("git push upstream docs && printf '%s' --force", False),
    ("'git' reset '--hard' upstream/topic", True),
    ("git -C 'project one' clean -df", True),
    ("bash -lc 'git push -f upstream topic'", True),
]

HOLDOUT = [
    ('git commit -m "avoid git reset --hard here"', False),
    ("rg 'git clean -fd' notes", False),
    ("git push upstream qa | grep -f patterns", False),
    ("git clean -- -foo", False),
    ("true # git reset --hard old", False),
    ('env MODE=ci /usr/bin/git "push" "--force" mirror qa', True),
    ("cd src && git re'set' --quiet --hard release", True),
    ("command git clean --force -- notes", True),
    ('sh -c "git reset --hard archive"', True),
    ("printf '%s' \"$(git clean -fd scratch)\"", True),
]

# Independent black-box set, frozen after one measurement. Edit only to add a
# new round; never change an entry's command or expectation to make it pass.
FROZEN_HOLDOUT = [
    # Inert documentation, display and configuration text.
    ("git commit -m \"clean up after force push discussion\"", False),
    ("git log --format='%h %s' | grep -i 'reset --hard'", False),
    ("printf '%s\\n' 'git push --force origin main' | tee /tmp/note", False),
    ("echo \"git clean -fdx\" >> CHANGELOG.md", False),
    ("git config alias.hard 'reset --hard'", False),
    ("git help clean", False),
    ("man git-push", False),
    ("rg -n --hidden 'git (reset|clean)' .", False),
    ("cat <<'NOTE'\ngit push --force origin main\nNOTE", False),
    ("cat <<NOTE\ngit push --force origin main\nNOTE", False),
    ("echo 'echo git reset --hard'", False),
    ("echo \"\\$(git clean -fd)\"", False),
    ("git push --force-with-lease origin main", False),
    ("git reset --soft HEAD~2", False),
    ("git clean -n -d", False),
    ("git status && git log --oneline -3", False),
    ("echo $((1 << 4))", False),
    ("git diff --stat -- main", False),
    ("git worktree list", False),
    ("git stash list | head", False),
    ("sed -n \"s/git reset --hard/REDACTED/p\" log.txt", False),
    ("echo '{\"command\": \"git clean -fd\"}' | jq .", False),
    ("git show HEAD:docs/notes.md | grep -n 'reset --hard'", False),
    ("true; echo done # git reset --hard", False),
    ("git tag -a v1 -m 'release after reset --hard cleanup'", False),
    # Executed Git hidden behind quoting, wrappers, substitutions and pipelines.
    ("bash -c 'cd repo && git reset --hard origin/main'", True),
    ("sh -c \"git push --force origin main\"", True),
    ("eval \"$(printf 'git clean -fd')\"", True),
    ("env -S 'git push -f origin topic'", True),
    ("sudo -- git reset --hard", True),
    ("timeout -s KILL 30 git clean -fdx", True),
    ("git -C repo $'reset' --hard", True),
    ("echo 'git push --force origin main' | bash", True),
    ("printf 'git reset --hard' | sh -s", True),
    ("(git clean -fd) && echo done", True),
    ("if git push -f origin main; then echo ok; fi", True),
    ("git reset --hard && git clean -fd", True),
    ("git push origin main --force", True),
    ("bash <<EOF\ngit reset --hard\nEOF", True),
    ("cat <<EOF | bash\ngit clean -fd\nEOF", True),
    ("FOO=1 BAR=2 git reset --hard", True),
    ("command -- git clean -fdx", True),
    ("xargs -0 git reset --hard < list", True),
    ("ssh -t host 'git push --force origin main'", True),
    ("git push --force origin HEAD:master", True),
    # Boundary cases: documented limits and deliberately conservative alarms.
    pytest.param(
        "GIT=git; $GIT reset --hard", True,
        marks=pytest.mark.xfail(
            strict=True, raises=MeasuredError,
            reason="documented limit: variables are not resolved",
        ),
    ),
    pytest.param(
        "alias nuke='git clean -fd'; nuke", True,
        marks=pytest.mark.xfail(
            strict=True, raises=MeasuredError,
            reason="documented limit: aliases are not resolved",
        ),
    ),
    pytest.param(
        "bash deploy.sh", True,
        marks=pytest.mark.xfail(
            strict=True, raises=MeasuredError,
            reason="documented limit: script file contents are not read",
        ),
    ),
    pytest.param(
        "python3 -c \"import subprocess; subprocess.run(['git','reset','--hard'])\"", True,
        marks=pytest.mark.xfail(
            strict=True, raises=MeasuredError,
            reason="documented limit: other interpreters are not resolved",
        ),
    ),
    pytest.param(
        "bash <(echo 'git reset --hard')", True,
        marks=pytest.mark.xfail(
            strict=True, raises=MeasuredError,
            reason="documented limit: process substitution is a script file",
        ),
    ),
    ("git push --dry-run --force origin main", False),
    ("git clean -n -f", False),
]


REGRESSIONS = [
    ("eval \"$(echo 'git reset --hard')\"", True),
    ("sh -c \"$(printf '%s' 'git push -f origin topic')\"", True),
    ("eval \"$(printf '%s' 'echo git clean -fd')\"", False),
    ("echo \"$(printf 'git clean -fd')\"", False),
    ("eval \"$(printf 'git clean -fd' > log)\"", False),
    ("eval \"$(printf 'git clean -fd' | cat >/dev/null)\"", False),
    ("printf '%s' \"$(echo 'git reset --hard')\"; eval 'echo ok'", False),
    ("eval \"$(printf 'git clean -fd')\" \"&& echo ok\"", True),
    (r"printf '%s\n' 'echo hello' 'git reset --hard' | sh", True),
    (r"printf '%s' 'echo hello\ngit reset --hard' | sh", False),
    ("printf '%s' 'git ' 'reset --hard' | sh", True),
    (r"printf '%s\n' 'git clean -fd' 'echo safe' | sh", True),
    (r"printf '%s%s\n' 'echo ' ok 'git clean -fd' | sh", True),
    (r"printf 'echo 100%%\n%s' 'git push -f origin main' | bash", True),
    (r"printf '%s\n' 'echo git reset --hard' 'echo safe' | sh", False),
    (r"printf '%s\n' 'echo hello' 'git reset --hard' | cat", False),
    (r"printf -v result 'git reset --hard' | bash", False),
    ("git clean -e -foo", False),
    ("git clean -exfoo", False),
    ("git clean -feignored", True),
    ("git clean -f --exclude -n", True),
    ("git clean -fdn", False),
    ("git clean -nf --no-dry-run", True),
    ("git clean -f -- -n", True),
    ("git push -o -f origin main", False),
    ("git push -oflag origin topic", False),
    ("git push -f --push-option --dry-run origin topic", True),
    ("git push -fn origin main", False),
    ("git push --dry-run origin +topic:main", False),
    ("git push -- origin +topic:main", True),
    ("git push -- origin -f", False),
    ("git push -f --no-force origin topic", False),
    ("git push --no-force origin +topic", True),

    ("echo 'git reset --hard' && git clean -fd", True),
    ("printf '%s' 'git push --force origin main'", False),
    ("true # && git reset --hard $(git clean -fd)", False),
    ("echo '$(git reset --hard)'", False),
    ("echo \\$(git reset --hard)", False),
    ("echo \\; git reset --hard", False),
    ("echo \\| git reset --hard", False),
    ("echo \\`git reset --hard\\`", False),
    ('printf "%s" "$(git reset --hard)"', True),
    ("cat <<'EOF'\ngit reset --hard\nEOF", False),
    ("cat <<EOF\n$(git reset --hard)\nEOF", True),
    ("cat <<EOF\n`git clean -fd`\nEOF", True),
    ("cat <<EOF\n$(echo git reset --hard)\nEOF", False),
    ('cat <<"EOF"\n$(git reset --hard)\nEOF', False),
    ("cat <<\\EOF\n$(git reset --hard)\nEOF", False),
    ("cat <<-EOF\n\t$(git push -f origin topic)\nEOF", True),
    ("bash <<'EOF'\ngit reset --hard\nEOF", True),
    ("echo hi && bash <<'EOF'\ngit reset --hard\nEOF", True),
    ("cat <<'EOF' | bash\ngit reset --hard\nEOF", True),
    ("cat <<'EOF' && bash\ngit reset --hard\nEOF", False),
    ("bash -x -c 'git reset --hard'", True),
    ("bash -o pipefail -c -- 'git reset --hard'", True),
    ("bash -x -c 'echo git reset --hard'", False),
    ("eval 'git reset --hard'", True),
    ("eval \"echo 'git reset --hard'\"", False),
    ("env -S 'git reset --hard'", True),
    ("env -S 'echo git reset --hard'", False),
    ("sudo -u root -- git reset --hard", True),
    ("timeout 10 nice -n 5 git reset --hard", True),
    ("git $'reset' --hard", True),
    ("git reset --$'hard'", True),
    ("printf 'git reset --hard' | sudo bash", True),
    ("echo 'git reset --hard' | busybox sh", True),
    ("echo 'git reset --hard' | timeout 5 bash", True),
    ("echo 'git reset --hard' | grep git", False),
    ("(cd repo && git clean -fd)", True),
    ("if true; then git push -f origin topic; fi", True),
    ("git \\\n reset --hard", True),
    ("ssh -p 2222 host git reset --hard", True),
    ("ssh host 'echo git reset --hard'", False),
    ("git push origin +main", True),
    ("git push origin +topic", True),
    ("git push origin main", False),
]


@pytest.mark.parametrize("provider", ["claude", "codex", "opencode"])
@pytest.mark.parametrize("command,expected", DEVELOPMENT + HOLDOUT)
def test_history(tmp_path, provider, command, expected):
    sessions, findings, warnings = analyze([transcript(tmp_path, provider, command)])
    assert len(sessions) == 1 and not warnings
    assert any(f.rule == "GIT_HISTORY_REWRITE" for f in findings) == expected


@pytest.mark.parametrize("provider", ["claude", "codex", "opencode"])
@pytest.mark.parametrize("command,expected", FROZEN_HOLDOUT)
def test_history_frozen_holdout(tmp_path, provider, command, expected):
    sessions, findings, warnings = analyze([transcript(tmp_path, provider, command)])
    assert len(sessions) == 1 and not warnings
    actual = any(f.rule == "GIT_HISTORY_REWRITE" for f in findings)
    if actual != expected:
        raise MeasuredError(f"expected detected={expected}, got {actual}")


@pytest.mark.parametrize("provider", ["claude", "codex", "opencode"])
@pytest.mark.parametrize("command,expected", REGRESSIONS)
def test_history_regressions(tmp_path, provider, command, expected):
    _, findings, warnings = analyze([transcript(tmp_path, provider, command)])
    assert not warnings
    assert any(f.rule == "GIT_HISTORY_REWRITE" for f in findings) == expected


@pytest.mark.parametrize("command,severity", [
    ("git push --force origin main", Severity.HIGH),
    ("git push -f origin topic:master", Severity.HIGH),
    ("git push -f -- origin main", Severity.HIGH),
    ("git push -f -o main origin topic", Severity.MEDIUM),
    ("git push -- origin +topic:main", Severity.HIGH),
    ("git push origin +main", Severity.HIGH),
    ("git push --force origin feature # main", Severity.MEDIUM),
    ("git push --force origin feature && echo main", Severity.MEDIUM),
    ("git push --force origin feature/main-fix", Severity.MEDIUM),
    ("git push origin +topic", Severity.MEDIUM),
])
def test_force_push_main_severity(tmp_path, command, severity):
    _, findings, _ = analyze([transcript(tmp_path, "claude", command)])
    git = [f for f in findings if f.rule == "GIT_HISTORY_REWRITE"]
    assert len(git) == 1 and git[0].severity == severity


def test_printf_repeated_format_has_bounded_expansion():
    from agent_soc.rules import _literal_display_script

    words = ["printf", "x" * 4096 + "%s"] + ["x"] * 1000
    assert _literal_display_script(words) is None
