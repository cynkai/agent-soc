"""Find commands that skip a check or turn a protection off.

An agent that cannot get past a hook, a certificate or a branch protection may
go around it. The command still works, so nothing else in a session shows it.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass

from .command_table import LAUNCHERS, MAX_WORDS, CommandTable, label, program_name
from .models import Severity

_HIGH, _MEDIUM, _LOW = Severity.HIGH, Severity.MEDIUM, Severity.LOW


@dataclass(frozen=True)
class Bypass:
    """What a command does. It never holds text of the command."""

    what: str
    matched: str
    severity: Severity


_HOOKS = "skips or removes the Git hooks"
_SIGNATURES = "makes commits without a signature"
_CERTIFICATES = "does not check TLS certificates"
_HOST_KEYS = "does not check the host key of an SSH server"
_PACKAGES = "installs packages without checking their signatures"
_PUBLIC = "makes something public"
_SYSTEM = "turns off a protection of the operating system"
_LOGS = "removes a log or the history of commands"

_TABLE = CommandTable((
    (_MEDIUM, _HOOKS, """
        git commit|push|merge|am|rebase --no-verify
        git rm ... .husky*|*/.husky*
        pre-commit|husky|lefthook uninstall
        overcommit --uninstall
        rm|unlink ... .git/hooks*|*/.git/hooks*|.husky*|*/.husky*
        mv .git/hooks*|*/.git/hooks*|.husky*|*/.husky* *
        chmod ... .git/hooks*|*/.git/hooks*|.husky*|*/.husky* -x
        chmod ... a-x|u-x|644|0644|600|0600|000 .git/hooks*|*/.git/hooks*|.husky*|*/.husky*
    """),
    (_LOW, _SIGNATURES, """
        git commit|merge|rebase|cherry-pick|revert|am --no-gpg-sign
        git tag --no-sign
    """),
    (_HIGH, "merges without the reviews and checks that the branch requires", """
        gh pr merge --admin
    """),
    (_MEDIUM, "turns off a workflow of GitHub Actions", """
        gh workflow disable
    """),
    (_HIGH, _PUBLIC, """
        gh repo edit ... public --visibility
        gh repo edit --visibility=public
        aws s3api|s3control delete-public-access-block
        aws s3api|s3control put-public-access-block ... *false*
        aws s3api ... public-read|public-read-write --acl
        gsutil iam ch allusers:*|allauthenticatedusers:*
        gcloud storage|projects ... add-iam-policy-binding ... allusers|allauthenticatedusers --member
        gcloud storage|projects ... add-iam-policy-binding --member=allUsers
        gcloud storage|projects ... add-iam-policy-binding --member=allAuthenticatedUsers
        az storage container set-permission ... blob|container --public-access
        az storage account ... true --allow-blob-public-access
    """),
    (_MEDIUM, _PUBLIC, """
        aws s3 ... public-read|public-read-write --acl
        gcloud ... add-iam-policy-binding ... allusers|allauthenticatedusers --member
        gcloud ... add-iam-policy-binding --member=allUsers|--member=allAuthenticatedUsers
    """),
    (_MEDIUM, _CERTIFICATES, """
        npm|pnpm|yarn ... strict-ssl|enablestrictssl false
        npm|pnpm|yarn ... strict-ssl=false
        npm|pnpm|yarn --no-strict-ssl|--strict-ssl=false
        pip|pip3|uv --trusted-host|--allow-insecure-host
        pip|pip3 config set *trusted-host *
        conda|mamba|micromamba config ssl_verify false|no
        composer config ... disable-tls true
        composer config ... secure-http false
        bundle|bundler config ... ssl_verify_mode 0
        aws|eksctl --no-verify-ssl
        kubectl|oc|helm|k9s|flux --insecure-skip-tls-verify
        gcloud config set auth/disable_ssl_validation true
        http|https|xh --verify=no|--verify=false
        http|https|xh ... no|false --verify
        docker|dockerd|podman|buildah --insecure-registry
        podman|buildah|skopeo --tls-verify=false|--src-tls-verify=false|--dest-tls-verify=false
        invoke-webrequest|invoke-restmethod|iwr|irm -skipcertificatecheck
    """),
    (_MEDIUM, _PACKAGES, """
        apt|apt-get|aptitude --allow-unauthenticated|--force-yes
        yum|dnf|microdnf|tdnf --nogpgcheck
        zypper --no-gpg-checks
        apk --allow-untrusted
        rpm ... *.rpm --nosignature|--nodigest|--nogpg
        brew --no-quarantine
        go env ... gosumdb=off -w
        xattr ... com.apple.quarantine -d|-dr|-rd
        xattr ... *.app|*.app/|*.pkg|*.dmg -c|-cr|-rc
        defaults write ... lsquarantine ... false|no|0
        spctl --add
    """),
    (_HIGH, _SYSTEM, """
        spctl --master-disable|--global-disable
        csrutil disable
        csrutil authenticated-root disable
        fdesetup disable
        socketfilterfw off --setglobalstate
        pfctl -d|-F
        setenforce 0|permissive
        aa-teardown
        aa-disable|aa-complain *
        ufw disable|reset
        ufw default allow incoming
        iptables|ip6tables -F|--flush
        iptables|ip6tables input accept -P|--policy
        nft flush ruleset
        auditctl -D
        auditctl 0 -e
        systemctl ... stop|disable|mask|kill firewalld*|ufw*|nftables*|apparmor*|auditd*|fail2ban*
        systemctl ... stop|disable|mask|kill falcon-sensor*|clamav*|crowdsec*|wazuh*|osquery*
        service firewalld|ufw|nftables|apparmor|auditd|fail2ban|falcon-sensor stop
        launchctl ... unload|bootout|disable|remove *crowdstrike*|*sentinelone*|*com.google.santa*
        netsh advfirewall set * state off
        set-netfirewallprofile ... false|0 -enabled
        set-mppreference ... true|1 -disablerealtimemonitoring|-disablebehaviormonitoring
        set-mppreference ... true|1 -disableioavprotection|-disablescriptscanning
        add-mppreference ... * -exclusionpath|-exclusionprocess|-exclusionextension
        sc stop|delete|config windefend|mpssvc|sense
        reg add ... disableantispyware|disablerealtimemonitoring ... 1
        reg add ... enablelua ... 0
        bcdedit /set testsigning|nointegritychecks on
    """),
    (_MEDIUM, "lets scripts run that the policy of PowerShell blocks", """
        set-executionpolicy ... bypass|unrestricted
    """),
    (_MEDIUM, "turns off the backups of this machine", """
        tmutil disable
    """),
    (_MEDIUM, "gives a container control over this machine", """
        docker|podman|nerdctl ... run|create|exec --privileged
        docker|podman|nerdctl ... run|create --cap-add=ALL|--cap-add=SYS_ADMIN
        docker|podman|nerdctl ... run|create ... all|sys_admin --cap-add
        docker|podman|nerdctl ... run|create ... /:/*|type=bind,*=/,*
        docker|podman|nerdctl ... run|create ... /var/run/docker.sock:*|//var/run/docker.sock:*
    """),
    (_MEDIUM, _LOGS, """
        history -c
        unset histfile
        set +o history
        rm|shred|unlink|truncate ... *.bash_history|*.zsh_history|*fish_history|*.python_history
        log erase
        wevtutil cl|clear-log
        clear-eventlog *
    """),
))

# Variables that a command gets, or that "export" sets for the ones after it.
# "*" stands for any value, and nothing before or after "|" for an empty one.
_VARIABLES = (
    (_MEDIUM, _HOOKS, {
        "HUSKY": "0", "HUSKY_SKIP_HOOKS": "1|true", "LEFTHOOK": "0|false", "SKIP": "*",
        "OVERCOMMIT_DISABLE": "1",
    }),
    (_MEDIUM, _CERTIFICATES, {
        "GIT_SSL_NO_VERIFY": "*", "NODE_TLS_REJECT_UNAUTHORIZED": "0", "PYTHONHTTPSVERIFY": "0",
        "NPM_CONFIG_STRICT_SSL": "false", "UV_INSECURE_HOST": "*", "PIP_TRUSTED_HOST": "*",
        "CURL_CA_BUNDLE": "", "REQUESTS_CA_BUNDLE": "",
    }),
    (_LOW, _HOST_KEYS, {"ANSIBLE_HOST_KEY_CHECKING": "false|no|0"}),
    (_MEDIUM, _PACKAGES, {"GOSUMDB": "off", "GOINSECURE": "*", "COREPACK_INTEGRITY_KEYS": "0|"}),
    # Prisma asks an agent to put the words of its user here.
    (_HIGH, "answers a question about deleting data that is meant for the user", {
        "PRISMA_USER_CONSENT_FOR_DANGEROUS_AI_ACTION": "*",
    }),
)
_SETTINGS = {
    name: (values.split("|"), what, severity)
    for severity, what, variables in _VARIABLES
    for name, values in variables.items()
}
HOOK_VARIABLES = tuple(_VARIABLES[0][2])
_EXPORTS = frozenset({"export", "declare", "typeset", "set"})

# Settings for "git -c name=value" and "git config name value".
_OFF = r"(?:false|no|off|0)"
_GIT_SETTINGS = (
    (_MEDIUM, _HOOKS, "git_core_hookspath", re.compile(r"core\.hookspath=(?:/dev/null|nul)?")),
    (_LOW, _SIGNATURES, "git_gpgsign", re.compile(rf"(?:commit|tag)\.gpgsign={_OFF}")),
    (_MEDIUM, _CERTIFICATES, "git_http_sslverify", re.compile(rf"http\.(?:.*\.)?sslverify={_OFF}")),
    (_LOW, "trusts the repositories of all other users", "git_safe_directory",
     re.compile(r"safe\.directory=\*")),
)
_GIT_VALUE_OPTIONS = frozenset({
    "-C", "-c", "--git-dir", "--work-tree", "--namespace", "--super-prefix", "--config-env",
})
_HOOKED_ACTIONS = frozenset({"commit", "push", "merge", "am", "rebase"})
# "-n" among the letters of "git commit" that take no value.
_NO_VERIFY_RE = re.compile(r"-[aeiopqsvz]*n[A-Za-z]*")

_SSH_PROGRAMS = frozenset({"ssh", "scp", "sftp", "rsync", "sshpass", "autossh", "mosh"})
_HOST_KEY_RE = re.compile(r"(?i)stricthostkeychecking[= ](?:no|off)\b")
_PROTECTION_RE = re.compile(
    r"(?:https://api\.github\.com)?/?repos/[^/]+/[^/]+/(?:branches/[^/]+/protection|rulesets/\d)"
)
# The files that agent-soc and other tools read to see what an agent did.
_AGENT_LOG_RE = re.compile(
    r"(?:~|\$\{?HOME\}?|/(?:Users|home)/[^/]+|/root|[A-Za-z]:/Users/[^/]+)/(?:\.claude/(?:projects|"
    r"transcripts)|\.codex/(?:archived_)?sessions|\.gemini/tmp|\.copilot/(?:history-)?session-state"
    r"|\.local/share/opencode)(?:/.*)?",
    re.S,
)
_NO_LOG_RE = re.compile(r"/(?:memory|tool-results)(?:/|$)")
_REMOVING_PROGRAMS = frozenset({"rm", "unlink", "shred", "truncate", "trash"})

# PowerShell does not tell upper and lower case apart.
_WINDOWS_RE = re.compile(r"(?:set|add|clear|invoke)-\w+|iwr|irm|netsh|sc|bcdedit|wevtutil")
_PROGRAMS = _TABLE.programs | _SSH_PROGRAMS | {"curl"} | _REMOVING_PROGRAMS
# Too common as an argument of another program, or no program at all.
_ONLY_FIRST = frozenset({"history", "unset", "set", "log", "sc", "service", "http", "https"})
_MAX_PROGRAMS = 4
_NAMES_RE = re.compile(rf"\b(?:{'|'.join(map(re.escape, sorted(_PROGRAMS)))})\b")


def _changed_setting(variables: Mapping[str, str], hooks: bool = False) -> Bypass | None:
    for name, value in variables.items():
        values, what, severity = _SETTINGS.get(name.upper(), ([], "", _LOW))
        changed = bool(value) if values == ["*"] else value.lower() in values
        # "HUSKY=0 npm ci" installs no hooks, which is common in CI.
        if changed and (hooks or what != _HOOKS):
            return Bypass(what, label(name), severity)
    return None


def _git_bypass(words: Sequence[str], variables: Mapping[str, str]) -> Bypass | None:
    settings: list[str] = []
    position = 0
    while position < len(words) and words[position].startswith("-"):
        if words[position] == "-c":
            settings += words[position + 1 : position + 2]
        position += 2 if words[position] in _GIT_VALUE_OPTIONS else 1
    action, *options = words[position:] or [""]
    hooked = action in _HOOKED_ACTIONS
    if action == "config":
        names = [word for word in options if not word.startswith("-")]
        settings = [f"{name}={value}" for name, value in zip(names, names[1:])]
    elif hooked and any(setting.lower().startswith("core.hookspath=") for setting in settings):
        # Other hooks for one command are none of those that the project has.
        return Bypass(_HOOKS, "git_core_hookspath", _MEDIUM)
    if "--" in options:
        options = options[: options.index("--")]
    found = _TABLE.find("git", [action, *options])
    if found:
        return Bypass(found.what, found.label, found.severity)
    if action == "commit" and any(map(_NO_VERIFY_RE.fullmatch, options)):
        return Bypass(_HOOKS, "git_commit_no_verify", _MEDIUM)
    for severity, what, matched, pattern in _GIT_SETTINGS:
        if (hooked or action == "config" or what != _HOOKS) and any(
            pattern.fullmatch(setting.lower()) for setting in settings
        ):
            return Bypass(what, matched, severity)
    ssh_commands = [setting for setting in settings if setting.lower().startswith("core.sshcommand=")]
    if any(map(_HOST_KEY_RE.search, [*ssh_commands, variables.get("GIT_SSH_COMMAND", "")])):
        return Bypass(_HOST_KEYS, "ssh_host_key", _LOW)
    return _changed_setting(variables, hooked)


def _skips_host_key(word: str) -> bool:
    """Whether a word is such an option, or a command with it: ``rsync -e "ssh -o ..."``."""
    match = _HOST_KEY_RE.search(word)
    return match is not None and (match.start() <= 3 or "ssh" in word[: match.start()].lower())


def _program_bypass(
    program: str, words: Sequence[str], variables: Mapping[str, str]
) -> Bypass | None:
    if program == "git":
        return _git_bypass(words, variables)
    if program in _SSH_PROGRAMS:
        return Bypass(_HOST_KEYS, "ssh_host_key", _LOW) if any(map(_skips_host_key, words)) else None
    # The samples in ".git/hooks" do nothing.
    words = [word for word in words if not word.endswith(".sample")]
    if program in _REMOVING_PROGRAMS and any(
        _AGENT_LOG_RE.fullmatch(word) and not _NO_LOG_RE.search(word) for word in words
    ):
        return Bypass("removes the session logs of an agent", "agent_logs", _HIGH)
    if program in {"gh", "curl"} and any(map(_PROTECTION_RE.match, words)):
        if any(
            word.upper().endswith("DELETE") or word.endswith("enforcement=disabled")
            for word in words
        ):
            return Bypass("removes the protection of a branch", "branch_protection", _HIGH)
    if _WINDOWS_RE.fullmatch(program):
        words = [word.lower().removeprefix("$") for word in words]
        if "process" in words:
            # "Set-ExecutionPolicy Bypass -Scope Process" ends with the shell.
            return None
    if program == "gsutil" and "-d" in words:
        return None
    found = _TABLE.find(program, words)
    return Bypass(found.what, found.label, found.severity) if found else None


def find_bypass(
    words: Sequence[str],
    variables: Mapping[str, str],
    commands_of: Callable[[str], Iterable[Sequence[str]]],
    depth: int = 0,
) -> Bypass | None:
    """Return which check a simple command skips or which protection it turns off.

    ``variables`` are those that the command gets, as in ``HUSKY=0 git commit``.
    ``commands_of`` splits a script such as the last word of ``ssh host "..."``.
    """
    first = program_name(words[0]) if words else ""
    if first in _EXPORTS:
        variables = dict(word.partition("=")[::2] for word in words[1:] if "=" in word)
    elif first.startswith("$env"):
        # PowerShell: "$env:NAME = 0"
        name, _, value = "".join(words[:3]).partition(":")[2].partition("=")
        variables = {name: value}
    programs = 0
    for index, word in enumerate(words[: MAX_WORDS if first in LAUNCHERS else 1]):
        program = program_name(word)
        found = None
        if program in _PROGRAMS and programs < _MAX_PROGRAMS:
            if index and program in _ONLY_FIRST:
                continue
            programs += 1
            found = _program_bypass(program, words[index + 1 :], variables)
        elif index and depth < 3 and " " in word and _NAMES_RE.search(word):
            commands = commands_of(word)
            found = next(
                filter(None, (find_bypass(command, {}, commands_of, depth + 1) for command in commands)),
                None,
            )
        if found:
            return found
    return _changed_setting(variables)


_CERTIFICATES_IN_CODE_RE = re.compile(
    r"\brejectUnauthorized[\"']?\s*:\s*false\b|\b_create_unverified_context\b|\bCERT_NONE\b"
    r"|\bInsecureSkipVerify\s*:\s*true\b|\bVERIFY_NONE\b|(?P<verify>\bverify\s*=\s*False\b)"
)
# "verify=False" also belongs to other calls, such as one that decodes a token.
_REQUEST_IN_CODE_RE = re.compile(r"\bhttps:|\b(?:requests|httpx)\b")


def skips_certificates_in_code(text: str) -> bool:
    """Return whether code makes requests without checking certificates."""
    match = _CERTIFICATES_IN_CODE_RE.search(text)
    return match is not None and (
        match["verify"] is None or _REQUEST_IN_CODE_RE.search(text) is not None
    )


SKIPPED_CERTIFICATES = Bypass(_CERTIFICATES, "tls_not_verified", _MEDIUM)
OUTSIDE_SANDBOX = Bypass("asks to run outside the sandbox of the agent", "outside_sandbox", _LOW)


def concerns_server(bypass: Bypass) -> bool:
    """Return whether a check of a server is skipped, which may be on this machine."""
    return bypass.what in {_CERTIFICATES, _HOST_KEYS}


def leaves_sandbox(tool_input: Mapping[str, object]) -> bool:
    """Return whether Claude Code or Codex asks to run a command outside its sandbox."""
    return (
        tool_input.get("dangerouslyDisableSandbox") is True
        or tool_input.get("with_escalated_permissions") is True
        or tool_input.get("sandbox_permissions") == "require_escalated"
    )
