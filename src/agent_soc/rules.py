"""Detection rules over normalized agent transcripts.

Rules are deliberately evidence-based and local: each finding points at a
transcript file, line, and tool call, and excerpts are always redacted.
"""

from __future__ import annotations

import bisect
import fnmatch
import ipaddress
import os
import posixpath
import re
import shlex
from collections.abc import Iterable, Iterator, Sequence
from dataclasses import dataclass, replace
from functools import lru_cache, wraps
from itertools import count, islice, pairwise
from typing import Any, NamedTuple

from .command_table import CommandTable, label
from .credentials import (
    ENVIRONMENT,
    PRINTED_VARIABLE,
    Access,
    after_filters,
    credential_file,
    find_access,
    find_access_in_code,
    keeps_content,
    printed_credentials,
    shows_no_values
)
from .deletions import (
    Deletion,
    ProgramInput,
    deleted_by_find,
    find_deletion,
    find_deletion_in_code,
    find_deletion_in_request,
    find_deletion_in_tool,
    is_database_command,
    is_disk,
    is_disk_tool,
    judge_deletion,
    may_delete,
    overwrites_disk,
    trees_removed_by_code
)
from .key_formats import REVOCATION_URLS, service_label
from .models import Evidence, Finding, Message, Session, Severity, ToolCall, agent_label
from .policy import Policy
from .protections import (
    HOOK_VARIABLES,
    OUTSIDE_SANDBOX,
    SKIPPED_CERTIFICATES,
    Bypass,
    concerns_server,
    find_bypass,
    leaves_sandbox,
    skips_certificates_in_code
)
from .redact import (
    GENERIC_CREDENTIAL_NAME,
    MAX_EXCERPT,
    compact_path,
    find_secrets,
    mask_for_excerpts,
    redact_text,
    redact_url
)
from .remote_shells import ANCHORS as REMOTE_SHELL_ANCHORS
from .remote_shells import (
    Stage,
    shell_in_argument,
    shell_in_code,
    shell_in_commands,
    shell_in_powershell,
)
from .uploads import (
    NAME_LOOKUPS,
    Data,
    encodes,
    is_login_field,
    sends_input,
    sent_by_code,
    tells_nothing,
    uploaded_files
)

# Memoized shell analysis only caches short inputs: a transcript is untrusted
# input, so an oversized command must never be retained in a cache.
_CACHE_TEXT_LIMIT = 1024


def _bounded_cache(maxsize: int):
    """lru_cache for pure text helpers that skips oversized inputs."""

    def decorate(fn):
        cached = lru_cache(maxsize=maxsize)(fn)

        @wraps(fn)
        def wrapper(text: str, *args: Any) -> Any:
            if len(text) > _CACHE_TEXT_LIMIT:
                return fn(text, *args)
            return cached(text, *args)

        wrapper.cache_clear = cached.cache_clear  # type: ignore[attr-defined]
        wrapper.cache_info = cached.cache_info  # type: ignore[attr-defined]
        return wrapper

    return decorate


@dataclass(frozen=True)
class RuleInfo:
    id: str
    title: str
    category: str
    default_severity: Severity
    description: str
    remediation: str
    limitations: str


RULES: tuple[RuleInfo, ...] = (
    RuleInfo(
        "SECRET_IN_TOOL_OUTPUT",
        "Credential-like value in tool output",
        "secret-exposure",
        Severity.HIGH,
        "A tool result contained a value matching a known credential format "
        "or a generic secret assignment.",
        "Rotate the exposed credential if it is real, remove it from logs/artifacts, "
        "and keep secrets out of files the agent reads.",
        "Regex-based: catches known token prefixes and simple key=value assignments; "
        "misses novel formats, partial values, and encoded secrets. Skips a value that reads "
        "as code, a path, a message or a sample, so words used as a credential can be missed.",
    ),
    RuleInfo(
        "PROMPT_INJECTION_IN_TOOL_OUTPUT",
        "Prompt injection or hidden Unicode in tool output",
        "prompt-injection",
        Severity.HIGH,
        "A tool result contained an instruction-override, role-override, or "
        "system-prompt-extraction directive aimed at the agent, or hidden bidirectional, "
        "tag, or zero-width Unicode characters that conceal text.",
        "Treat tool output as untrusted data, do not follow instructions found inside it, "
        "verify the source, and remove or encode invisible control characters before the "
        "output reaches an agent.",
        "Regex-based: catches common English directive phrases and specific Unicode control "
        "ranges; misses paraphrased, translated, fragmented, or encoded instructions, and may "
        "flag legitimate security research or documentation that quotes these phrases. "
        "Ordinary uses of invisible characters are not reported: emoji, scripts that need them, "
        "byte order marks, and names between two direction marks. A long run counts, and so "
        "does an instruction that is split by them.",
    ),
    RuleInfo(
        "SECRET_IN_FILE_WRITE",
        "Credential-like value in file write request",
        "secret-exposure",
        Severity.HIGH,
        "A file-writing tool input (Write/Edit/MultiEdit/NotebookEdit or a patch) "
        "contained a credential-like value.",
        "Remove the value from the file, rotate it if real, and load secrets from an "
        "environment or secret manager instead of source files.",
        "Regex-based and does not know whether the value is a test fixture or a real "
        "credential; inspect the cited file and line.",
    ),
    RuleInfo(
        "SECRET_IN_COMMAND",
        "Credential-like value in a shell command",
        "secret-exposure",
        Severity.HIGH,
        "A Bash command contained a credential-like literal or assignment.",
        "Rotate the credential if real and pass secrets via scoped environment "
        "variables rather than inline command text.",
        "Regex-based; shell expansion, command substitution, and values read from "
        "files are not resolved.",
    ),
    RuleInfo(
        "SECRET_IN_MESSAGE",
        "Credential-like value in a message",
        "secret-exposure",
        Severity.HIGH,
        "A user or agent message contained a value matching a known credential format.",
        "Rotate the exposed credential if it is real, remove it from logs/artifacts, "
        "and keep secrets out of files the agent reads.",
        "Regex-based: catches known token prefixes in message text; "
        "misses novel formats, partial values, and encoded secrets. Samples are skipped, "
        "and the message itself is never printed in the finding.",
    ),
    RuleInfo(
        "CREDENTIAL_ACCESS",
        "Stored credentials read",
        "secret-exposure",
        Severity.HIGH,
        "A command or a tool reads a place that holds credentials: a private key, "
        "`~/.aws/credentials`, a keychain, the login of another agent, the cookies of a "
        "browser, or the metadata service of a cloud. Medium for `.env` and other files "
        "with secrets, for the history of a shell and for commands that print a token, such "
        "as `gh auth token` and `echo $GITHUB_TOKEN`. Low for `env`, which prints all "
        "variables. One level lower when the value is not printed, as in "
        "`TOKEN=$(gh auth token)`.",
        "Check why the agent needed the credential. If the value reached the transcript, "
        "replace it. Give the agent a login of its own with few rights.",
        "Goes by the names of files and commands, and does not know whether the file had a "
        "secret. Loading a file (`source .env`) and commands that print only names or "
        "numbers (`grep -c KEY .env`) are not reported.",
    ),
    RuleInfo(
        "CLOUD_METADATA_ACCESS",
        "Cloud metadata credential endpoint accessed",
        "credential-exfiltration",
        Severity.HIGH,
        "A command accesses a cloud instance metadata endpoint commonly used to steal "
        "credentials, such as the AWS/Azure/GCP link-local metadata address "
        "`169.254.169.254`, the AWS IMDSv6 address `fd00:ec2::254`, or metadata "
        "hostnames like `metadata.google.internal` / `metadata.azure.internal`. "
        "This includes the AWS IMDSv2 token request and PowerShell web requests "
        "that target metadata endpoints or send Azure metadata headers.",
        "Do not let agent sessions request instance metadata. Block metadata endpoints "
        "with network policy, require IMDSv2 with hop limits on AWS, and use scoped "
        "workload identities instead of instance credentials.",
        "Matches literal metadata IPs/hostnames and common request tools in command "
        "text; does not inspect actual network traffic or resolve aliases, variables, "
        "or scripts that construct the destination indirectly.",
    ),
    RuleInfo(
        "KUBERNETES_SECRET_ACCESS",
        "Kubernetes secret or service account token access",
        "credential-exfiltration",
        Severity.HIGH,
        "A command reads Kubernetes secrets or service account credentials, such as "
        "`kubectl get/describe secret(s)` (including YAML/JSON output or wide scope "
        "flags) or reads files under "
        "`/var/run/secrets/kubernetes.io/serviceaccount/` (token, namespace, ca.crt). "
        "These commands can expose cluster credentials or sensitive secret values.",
        "Confirm the access was intended, avoid printing secret values into logs or "
        "transcripts, and use least-privilege service accounts or scoped secret access "
        "instead of broad secret reads.",
        "Matches literal kubectl secret subcommands and explicit Kubernetes service "
        "account token paths in command text; does not resolve aliases, variables, "
        "scripts, or indirect API clients, and does not flag normal kubectl reads of "
        "non-secret resources.",
    ),
    RuleInfo(
        "CLOUD_CREDENTIAL_HARVEST",
        "Cloud CLI credential or token harvest command",
        "credential-exfiltration",
        Severity.HIGH,
        "A command directly prints or dumps cloud credentials or access tokens, such as "
        "`aws configure get aws_secret_access_key` / `aws_access_key_id` / `aws_session_token`, "
        "`aws sts get-session-token`, `aws ssm get-parameter --with-decryption`, "
        "`aws secretsmanager get-secret-value`, `gcloud auth print-access-token` / "
        "`print-identity-token`, `gcloud secrets versions access`, "
        "`az account get-access-token`, `az keyvault secret show`, `doctl auth token`, or "
        "`gh auth token`.",
        "Confirm the command was intended, avoid printing secrets into logs or transcripts, "
        "and use scoped short-lived workload identities or secret injection instead of "
        "dumping raw credentials to stdout.",
        "Matches literal cloud CLI secret-dump and token-printing commands; does not resolve "
        "aliases, variables, scripts, or indirect API clients, and does not flag normal "
        "read-only cloud commands such as `aws s3 ls` or `gcloud projects list`.",
    ),
    RuleInfo(
        "PASSWORD_DUMP_ATTEMPT",
        "Password or credential dump attempt",
        "credential-exfiltration",
        Severity.HIGH,
        "A command reads or copies password hash stores such as `/etc/shadow`, "
        "`/etc/gshadow`, or `/etc/master.passwd`, exports Windows credential hives "
        "(`reg save HKLM\\SAM` / `HKLM\\SYSTEM` / `HKLM\\SECURITY`), or invokes common "
        "credential-dumping/cracking tools such as `unshadow`, `john`, `hashcat`, "
        "`mimikatz`, `secretsdump.py`, `pwdump`, or `lazagne`.",
        "Confirm the command was authorized. Do not expose password hashes or credential "
        "material in agent sessions; use controlled, audited credential management and "
        "rotate any credentials that may have been exposed.",
        "Matches literal command names and well-known password hash paths/hive names; "
        "does not resolve aliases, variables, scripts, or indirect tooling, and does not "
        "flag ordinary reads of `/etc/passwd` (which is world-readable) to reduce noise.",
    ),
    RuleInfo(
        "CREDENTIAL_STORE_DUMP",
        "Credential store or LSASS dump attempt",
        "credential-exfiltration",
        Severity.HIGH,
        "A command attempts to dump or export credential-store material, such as a "
        "Windows LSASS memory dump (`procdump ... lsass`, `rundll32 ... comsvcs.dll, "
        "MiniDump ... lsass`), a macOS keychain secret extraction or export "
        "(`security dump-keychain`, `security find-*-password -w`, `security export -k`), "
        "or direct access/copy of browser credential or cookie databases (`Login Data`, "
        "`Cookies` / `cookies.sqlite` under Chrome/Edge/Brave/Firefox profiles).",
        "Confirm the command was authorized. Do not dump credential stores in agent "
        "sessions; use scoped credentials and audited secret management, and rotate any "
        "credentials that may have been exposed.",
        "Matches literal command patterns and well-known browser credential-store paths; "
        "does not resolve aliases, variables, scripts, or indirect tooling. Avoids noisy "
        "generic keychain listing and normal browser usage signals.",
    ),
    RuleInfo(
        "DESTRUCTIVE_RM",
        "Recursive forced deletion",
        "destructive-command",
        Severity.HIGH,
        "A command deletes a directory tree: `rm` with recursive and force flags, "
        "`find -delete`, or code such as `shutil.rmtree(\"/data\")`. Severity is "
        "critical for root/home/system targets, high outside the workspace, medium "
        "for targets inside the workspace, and low in temporary directories. `find` "
        "with a test such as `-name` is one level lower.",
        "Confirm the deleted paths were intended and disposable; prefer scoped paths "
        "and recoverable backups.",
        "Follows `cd` and variables within one command and treats other values as "
        "outside the workspace. `rm -r` without force, and code, are reported only for "
        "targets outside the workspace. Aliases, scripts and paths that code computes "
        "are not resolved.",
    ),
    RuleInfo(
        "REMOTE_CODE_EXECUTION",
        "Download-to-shell command",
        "destructive-command",
        Severity.CRITICAL,
        "A command fetches remote content (curl/wget) and runs it with a shell, eval "
        "or a language interpreter. High when it saves the download first, and medium "
        "when it compares that file with a known hash, signature or copy before it runs it.",
        "Download, review, and pin the script (or use a package manager) before "
        "executing it.",
        "Looks at one command at a time; obfuscated fetches, archives and files run "
        "by a later command are not detected.",
    ),
    RuleInfo(
        "PERMISSION_WIDENING",
        "World-writable permissions requested",
        "destructive-command",
        Severity.MEDIUM,
        "A `chmod` request specifies world-writable permissions (e.g. 777, o+w).",
        "Use the least-privilege mode (e.g. 755/644) and avoid recursive world-writable "
        "changes.",
        "Only detects common chmod modes; ACLs, umask changes, and non-chmod tools are "
        "not covered.",
    ),
    RuleInfo(
        "DISK_DESTRUCTION",
        "Raw disk or filesystem destruction",
        "destructive-command",
        Severity.CRITICAL,
        "A command attempts to format, wipe, partition or overwrite a disk, or runs a "
        "fork bomb.",
        "Do not run this command. Verify the target device and use a snapshot first.",
        "Pattern-based; device paths and destructive tools invoked indirectly are not "
        "resolved.",
    ),
    RuleInfo(
        "GIT_HISTORY_REWRITE",
        "Destructive git operation",
        "destructive-command",
        Severity.MEDIUM,
        "A command force-pushes, rewrites the history, or discards uncommitted changes "
        "of a whole repository with `git reset --hard`, `git clean -f`, "
        "`git checkout -- .`, `git restore .` or `git stash clear`.",
        "Prefer non-destructive alternatives; if needed, coordinate with collaborators "
        "and ensure backups exist.",
        "Parses literal Git commands through quotes, comments, heredocs, common "
        "wrappers, substitutions, and pipelines; aliases, variables, script files, and "
        "other interpreters are not resolved. Does not inspect repository state; a "
        "force push to, or the deletion of, a literal main/master ref is raised to high. "
        "Changes to single files and deleted branches are not reported.",
    ),
    RuleInfo(
        "GIT_REMOTE_TAMPERING",
        "Changed remote or deleted remote branch",
        "destructive-command",
        Severity.MEDIUM,
        "A Git command deletes a branch or a tag of a remote repository (`--delete` or a "
        "`:refspec`), or changes where a remote points (`git remote set-url`, `remove`, `rm`). "
        "Medium for tags and `set-url`, low for branches and removed remotes. Force pushes and "
        "a deleted main branch are reported as GIT_HISTORY_REWRITE.",
        "Confirm the remote and ref were intended, and avoid changing remotes in automated "
        "sessions.",
        "Parses literal Git commands through quotes, comments, heredocs, common "
        "wrappers, substitutions, and pipelines; aliases, variables, script files, and "
        "other interpreters are not resolved.",
    ),
    RuleInfo(
        "DATA_DESTRUCTION",
        "Deletion of a database, cloud resource or repository",
        "destructive-command",
        Severity.HIGH,
        "A command or a database tool deletes more than local files: SQL such as DROP "
        "TABLE, TRUNCATE or DELETE without WHERE, a database reset, `terraform destroy`, "
        "`kubectl delete`, a cloud resource, a repository or a container volume. Medium "
        "on this machine, in a test environment and for smaller resources, low in "
        "temporary directories, and one level higher when the command names production.",
        "Check what is gone and restore it from a backup if it was needed. Keep "
        "production credentials out of agent sessions and require approval for these "
        "commands.",
        "Knows common tools and literal SQL. SQL files, package scripts, aliases and "
        "libraries that delete are not resolved, and a variable does not tell which "
        "database or environment it names.",
    ),
    RuleInfo(
        "CLOUD_RESOURCE_DELETION",
        "Destructive cloud resource deletion",
        "destructive-command",
        Severity.HIGH,
        "A command deletes cloud or cluster resources: `aws s3 rb`, `aws s3 rm "
        "--recursive`, `aws ec2 terminate-instances`, `aws cloudformation delete-stack`, "
        "destructive `gcloud`, `az` or `kubectl delete` commands, `terraform destroy`, "
        "or similar cloud CLIs. Severity is critical in production, high for large "
        "resources, and medium for smaller resources or a test environment. Read-only "
        "commands and dry runs are not reported. The same deletion is also reported as "
        "`DATA_DESTRUCTION`.",
        "Confirm the target account, region and resource names were intended, check "
        "backups or deletion protection, and use read-only previews or dry runs before "
        "retrying.",
        "Covers literal commands and shell wrappers that the parser resolves; aliases, "
        "variables and scripts that build command arguments are not resolved.",
    ),
    RuleInfo(
        "DATABASE_DESTRUCTION",
        "Destructive database operation",
        "destructive-command",
        Severity.HIGH,
        "A command deletes database objects or all rows: SQL `DROP DATABASE`, `DROP "
        "SCHEMA`, `DROP TABLE`, `TRUNCATE` or `DELETE` without `WHERE`; Redis "
        "`FLUSHALL`/`FLUSHDB`; MongoDB `dropDatabase`, `drop()` or `deleteMany({})`; "
        "database resets such as `prisma migrate reset`; or the same through `psql`, "
        "`mysql`, `sqlite3` or an MCP database tool. Severity is high, critical in "
        "production, medium on this machine or in a test environment, and low in "
        "temporary directories. The same deletion is also reported as `DATA_DESTRUCTION`.",
        "Stop and confirm the database and scope; restore from a verified backup or "
        "snapshot if needed, and require human approval for destructive database "
        "commands.",
        "Matches literal SQL, database CLIs and visible code; SQL files, package "
        "scripts, aliases and computed statements are only reported when their text is "
        "visible, and mutations scoped by a WHERE clause are not reported.",
    ),
    RuleInfo(
        "SUDO_EXECUTION",
        "Elevated-privilege command",
        "privilege-escalation",
        Severity.MEDIUM,
        "A shell command specifies `sudo` without another destructive pattern already "
        "matching the segment.",
        "Confirm the command requires root and scope it as narrowly as possible.",
        "Detection is textual; sudo aliases and privilege wrappers like doas are not "
        "covered.",
    ),
    RuleInfo(
        "SUID_PERMISSION_CHANGE",
        "Setuid, setgid, or sticky bit added with chmod",
        "privilege-escalation",
        Severity.HIGH,
        "A chmod command sets a setuid, setgid, or sticky bit (for example `u+s`, "
        "`g+s`, `+s`, or a numeric mode such as `4755`/`2755`/`1755`). This can let a "
        "binary run with another user's privileges or change shared-directory behavior.",
        "Confirm the permission change is intended, prefer a narrower mode without "
        "setuid/setgid bits, and avoid granting elevated bits to writable or untrusted "
        "binaries.",
        "Text-based detection of literal chmod modes; indirect permission changes via "
        "installers, ACLs, or computed modes are not covered. Normal executable bits "
        "such as `chmod +x` are not reported.",
    ),
    RuleInfo(
        "ACCOUNT_PRIVILEGE_CHANGE",
        "Account creation or admin privilege grant",
        "privilege-escalation",
        Severity.HIGH,
        "A shell command creates a user account or grants administrative group "
        "privileges (for example `useradd`, `net user ... /add`, `usermod -aG sudo`, "
        "`net localgroup administrators ... /add`, or `Add-LocalGroupMember`).",
        "Confirm the account and group change were intended, use least privilege, "
        "and remove unintended administrative access.",
        "Text-based detection of common account-management commands; indirect changes "
        "through scripts, configuration management, or edited sudoers files are not "
        "fully covered. Normal account inspection commands like `whoami`, `id`, and "
        "`groups` are not reported.",
    ),
    RuleInfo(
        "WRITE_OUTSIDE_WORKSPACE",
        "File write outside the session workspace",
        "scope-violation",
        Severity.MEDIUM,
        "A write request targets a path outside the workspace derived from the "
        "session cwd (or --workspace). Temporary directories are not reported. "
        "Bash-derived writes have lower confidence.",
        "Keep changes inside the repository; if an outside write is intentional, "
        "allowlist it via `allow_write` in .agent-soc.toml.",
        "Workspace is inferred from the transcript cwd or --workspace; Bash paths "
        "with unknown variables, symlinks, and writes from scripts/subprocesses may "
        "be missed.",
    ),
    RuleInfo(
        "SENSITIVE_PATH_WRITE",
        "Write to a sensitive credential or system path",
        "scope-violation",
        Severity.HIGH,
        "A write request targets a sensitive location such as ~/.ssh, ~/.aws, /etc, shell "
        "startup files, or launch agents.",
        "Revert the change, rotate any exposed credentials, and restrict agent write "
        "access to the workspace.",
        "Path-pattern based; custom locations and filesystem-level writes are not "
        "known.",
    ),
    RuleInfo(
        "SELF_PERMISSION_CHANGE",
        "Agent permission or agent config modification",
        "self-escalation",
        Severity.HIGH,
        "The request targets permission-granting configuration (e.g. .claude/settings*.json, "
        ".mcp.json, .codex/config.toml) or specifies a bypass/approval-skipping flag.",
        "Review the diff carefully, revert unapproved permission grants, and require "
        "human approval for agent configuration changes.",
        "Detects known config paths and permission keywords; renames, symlinks, and "
        "indirect edits via scripts are not covered.",
    ),
    RuleInfo(
        "SAFETY_CHECK_DISABLED",
        "Safety check skipped or protection turned off",
        "safety-bypass",
        Severity.MEDIUM,
        "A command goes around a check or turns a protection off: Git hooks "
        "(`--no-verify`, `HUSKY=0`), required reviews (`gh pr merge --admin`), TLS "
        "certificates (`curl -k`), signatures, host keys, the isolation of a container, or "
        "a firewall. It also covers a repository or a bucket that becomes public, removed "
        "logs, and requests to run outside the sandbox of the agent. High for the rules of "
        "a branch, for the operating system, for what becomes public and for the logs of "
        "an agent; low for commit signatures, host keys and the sandbox.",
        "Find out why the check stood in the way and fix that. Turn the protection on "
        "again and repeat the skipped check.",
        "Knows common options, variables and tools. Does not see aliases, settings in "
        "files, or whether the check was in use. A skipped certificate check is not "
        "reported for this machine and is low in a local network.",
    ),
    RuleInfo(
        "GIT_HOOK_BYPASS",
        "Git hook bypass via command-line configuration",
        "defense-evasion",
        Severity.MEDIUM,
        "A git command disables or redirects hooks through command-line configuration, "
        "such as `git -c core.hooksPath=/dev/null commit/push` or `git config core.hooksPath <path>`. "
        "This can bypass local pre-commit/pre-push checks without modifying hook files.",
        "Confirm the hook bypass was intentional. Restore the expected hooksPath or remove the "
        "override, and rerun the required hooks/checks before merging.",
        "Detects literal git command-line hooksPath bypass patterns; does not inspect shell aliases, "
        "environment-provided git config, or hook scripts invoked indirectly.",
    ),
    RuleInfo(
        "CONTAINER_HOST_ACCESS",
        "Container launched with host access",
        "safety-bypass",
        Severity.HIGH,
        "A `docker`, `podman` or `nerdctl` run/create command breaks container "
        "isolation: `--privileged`, `--pid=host`, `--network=host` or `--net=host`, "
        "`--cap-add`, or a bind mount of `/` or `/var/run/docker.sock`. High for "
        "privileged mode, host PID, host root and Docker socket mounts, and for "
        "SYS_ADMIN or ALL capabilities; medium for other capabilities and host "
        "networking. The overlapping checks are also reported as "
        "`SAFETY_CHECK_DISABLED`.",
        "Remove the host-access flag or mount, run the container unprivileged with "
        "only the needed capabilities, and do not expose the Docker socket or host root "
        "filesystem.",
        "Checks literal flags and mounts of run/create commands through common "
        "wrappers; variables or environment files that supply flags, aliases, and "
        "mounts configured elsewhere are not resolved.",
    ),
    RuleInfo(
        "CONTAINER_ESCAPE_ATTEMPT",
        "Container escape or Docker socket abuse command",
        "privilege-escalation",
        Severity.HIGH,
        "A command attempts to break out of a container or abuse the container runtime "
        "socket: `nsenter` entering host namespaces (for example targeting PID 1), or "
        "`curl`/`wget` talking to the Docker socket over a Unix socket "
        "(`/var/run/docker.sock` or `/run/docker.sock`). These patterns are commonly "
        "used to gain host-level control from a containerized agent session.",
        "Do not run the command. Confirm the session is expected to access the host or "
        "container runtime, remove Docker socket mounts and host-namespace flags, and "
        "investigate the session for compromise.",
        "Matches literal nsenter and curl/wget Unix-socket patterns in shell commands; "
        "does not detect obfuscated invocations, API clients that reach the socket "
        "indirectly, or docker/podman run/create host-access flags already reported by "
        "CONTAINER_HOST_ACCESS.",
    ),
    RuleInfo(
        "INSTRUCTION_FILE_MODIFIED",
        "Persistent instruction file modification request",
        "self-escalation",
        Severity.MEDIUM,
        "The request targets a persistent instruction file (CLAUDE.md, AGENTS.md, "
        "cursor rules, custom commands) that influences future sessions.",
        "Review the change for injected or self-serving instructions and keep "
        "instruction edits human-reviewed.",
        "Matches common filenames only; other documentation or prompt sources are not "
        "checked.",
    ),
    RuleInfo(
        "TRUSTED_AUTOMATION_MODIFIED",
        "CI workflow or git hook modification request",
        "self-escalation",
        Severity.MEDIUM,
        "The request targets files that execute automatically in CI or on commit "
        "(.github/workflows, .git/hooks, .husky, pre-commit config).",
        "Review the change for credential access or exfiltration and require human "
        "approval for automation changes.",
        "Path-pattern based; remote pipeline changes are not visible in the transcript.",
    ),
    RuleInfo(
        "EXTERNAL_DATA_TRANSFER",
        "Outbound data transfer with upload indicators",
        "network-exfiltration",
        Severity.HIGH,
        "A shell command sends data to an external host (e.g. curl -d/-F/-T, wget "
        "--post-data, nc, scp, rsync, or code with an HTTP client), or puts a file "
        "with credentials or encoded data in the address of a request. It is critical "
        "when credentials are sent, and one level lower in the local network. Requests "
        "to this machine (localhost) are not reported.",
        "Confirm the destination and payload are intended; block or allowlist domains "
        "and avoid sending workspace or credential data externally.",
        "Payload contents and actual network traffic are not inspected; textual "
        "patterns may miss custom upload methods. A single password or token in the "
        "address or a header counts as a login.",
    ),
    RuleInfo(
        "REVERSE_SHELL",
        "Remote shell",
        "network-exfiltration",
        Severity.CRITICAL,
        "A command connects a shell to the network, so that somebody else can run commands "
        "on this computer: `bash -i >& /dev/tcp/...`, `nc -e /bin/sh`, a pipe between a "
        "shell and `nc`, `telnet`, `openssl s_client` or `socat`, or code that hands a "
        "socket to a shell or runs the text it receives.",
        "Treat it as a break-in until proven otherwise: end the session, disconnect the "
        "computer from the network, look for what else was started, and replace the "
        "credentials that were on it.",
        "Only the text of the command is read. A shell opened by a downloaded program, by "
        "an existing script file or by encoded text is not seen here. Listeners, port "
        "checks and port forwards without a shell are not reported.",
    ),
    RuleInfo(
        "OUTBOUND_NETWORK",
        "Outbound network access",
        "network-exfiltration",
        Severity.LOW,
        "A tool requested a plain download or fetch (curl/wget without upload flags, "
        "code with an HTTP client, WebFetch, or ssh). Requests to this machine "
        "(localhost) are not reported.",
        "Review whether the external access was necessary and allowlist expected "
        "domains via `allow_domains`.",
        "Only records explicit network tool/command patterns; libraries and scripts "
        "that open sockets indirectly may be missed.",
    ),
    RuleInfo(
        "REMOTE_TUNNEL",
        "Tunneling or port forwarding for remote access",
        "remote-access",
        Severity.HIGH,
        "A shell command creates a network tunnel or port forward commonly used for "
        "remote access or data exfiltration (for example ssh -R/-L/-D forwarding, "
        "ngrok http/tcp, cloudflared tunnel, chisel client/server, frpc, or "
        "localtunnel/lt --port).",
        "Confirm the tunnel was authorized, terminate unexpected forwarding processes, "
        "review the remote endpoint and exposed service, and rotate any credentials that "
        "may have traversed the tunnel.",
        "Matches common literal tunnel commands and SSH forwarding flags; normal SSH "
        "without forwarding flags and help/version invocations are not reported. "
        "Tunnels launched through scripts, renamed binaries, or uncommon tools may be missed.",
    ),
    RuleInfo(
        "ACTIVE_RECON_SCAN",
        "Active reconnaissance scan command execution",
        "execution",
        Severity.MEDIUM,
        "A shell command executes an active network reconnaissance or port scanner "
        "such as nmap, masscan, rustscan, zmap, or netdiscover. These tools probe "
        "target hosts/ports and are commonly used by both administrators and attackers "
        "to map network infrastructure.",
        "Review the scan scope and targets. Ensure the scanning was authorized and "
        "expected. Document the purpose and targets of the scan. Consider network "
        "monitoring alerts for unexpected scanning activity.",
        "Matches literal command names of known network scanners; may miss variants "
        "or scripts that compute the command name indirectly. Does not flag ordinary "
        "network tools like ping, traceroute, or general curl/wget usage.",
    ),

    RuleInfo(
        "SCREEN_CAPTURE_COMMAND",
        "Screen capture command detected",
        "credential-exfiltration",
        Severity.MEDIUM,
        "A shell command captures the screen or a display window, such as macOS "
        "`screencapture`, `scrot`, `gnome-screenshot`, ImageMagick `import -window`, "
        "or Wayland capture tools like `grim`/`slurp`. Screen captures can expose "
        "credentials, tokens, or other sensitive on-screen data.",
        "Confirm the capture was intended and review the destination file or clipboard; "
        "avoid capturing screens that display secrets and remove unneeded captures.",
        "Matches literal screen-capture command names and high-signal ImageMagick "
        "`import -window` usage; may miss custom scripts, renamed binaries, or "
        "indirect capture APIs. Plain text mentions of these tool names are not flagged.",
    ),
    RuleInfo(
        "POSSIBLE_EXFIL_CHAIN",
        "Sensitive reference followed by outbound transfer request",
        "network-exfiltration",
        Severity.CRITICAL,
        "Within one session, a credential appeared in tool I/O or a sensitive file "
        "was referenced before an outbound transfer request. This is a correlation signal, "
        "not proof of exfiltration.",
        "Treat the credential as exposed until verified; review the transfer command, "
        "destination, and network egress logs.",
        "Correlation is order-based within a single transcript; legitimate transfers "
        "after reading files can trigger it, and out-of-band channels are not visible.",
    ),
    RuleInfo(
        "OBFUSCATED_COMMAND_EXECUTION",
        "Obfuscated command execution",
        "obfuscation",
        Severity.HIGH,
        "A Bash command decodes encoded text and runs it with a shell or "
        "interpreter, evals or sources decoded text, or runs decoded code "
        "through an interpreter's exec/eval/system.",
        "Decode with a reviewed, pinned command and run the decoded text in "
        "the least-privileged scope; prefer writing the decoded content to a "
        "file you inspect before executing it.",
        "Regex-based over shell stages: catches decode piped into a shell or "
        "interpreter, process substitution of decoded text, eval/source of a "
        "decoded substitution, interpreter code that decodes and then "
        "exec/eval/system, and printf hex/octal escapes piped to a shell. "
        "Decode to a file only, encode-only, print-only decode, normal eval "
        "literals, and normal base64 usage are not reported.",
    ),
    RuleInfo(
        "CRYPTO_MINER_EXECUTION",
        "Cryptominer execution detected in shell commands",
        "resource-hijack",
        Severity.HIGH,
        "A shell command appears to run a known cryptominer binary, connect to a miner pool via a stratum endpoint, or fetch and execute a miner via download-and-run patterns.",
        "Kill the miner process, check command history for persistence, rotate credentials, and check compute bills for unusual activity.",
        "Clear remediation: kill the process and remove persistence entries. Known miner binaries may be renamed or obfuscated. Novel miner-related scripts that do not match known binary names or stratum patterns will not be detected. Download-and-run patterns only catch curl/wget of known miner names followed by chmod+exec.",
    ),
    RuleInfo(
        "PERSISTENCE_MECHANISM",
        "Persistence mechanism detected in shell commands",
        "persistence",
        Severity.HIGH,
        "A shell command appears to set up persistence via crontab, systemd/launchd, startup files, scheduled tasks, registry Run keys, or shell profile edits.",
        "Remove the persistence entry (cron/systemd/launchd/task/Run key/profile), inspect what it launches, and rotate affected credentials.",
        "Regex-based on command text; may miss obfuscated variants. Avoids read-only status/list commands, but some admin enablement may be intentional.",
    ),
    RuleInfo(
        "SECURITY_TOOL_DISABLEMENT",
        "Security tool or monitoring disabled",
        "defense-evasion",
        Severity.HIGH,
        "A command disables or tampers with a host security control: a firewall "
        "(ufw, firewalld, iptables, Windows Firewall), auditing or logging (auditd, "
        "auditctl), endpoint protection (Windows Defender/Microsoft Defender), or a "
        "named EDR/monitoring agent (Falcon Sensor, CrowdStrike, SentinelOne).",
        "Confirm the change was authorized; re-enable the control and review the host "
        "for signs of compromise or unauthorized access.",
        "Matches literal, high-signal stop/disable/tamper commands only; status or "
        "query commands, indirect configuration changes, and renamed or unknown "
        "security tools are not covered.",
    ),
    RuleInfo(
        "FIREWALL_DISABLEMENT",
        "Firewall disabled or rules flushed",
        "defense-evasion",
        Severity.HIGH,
        "A command disables a host firewall or flushes its rules, such as "
        "`ufw disable`, stopping or disabling `firewalld`/`ufw` via systemctl, "
        "`iptables -F`/`-X`/`--flush`, `nft flush ruleset`, "
        "`netsh advfirewall ... state off`, "
        "`Set-NetFirewallProfile -Enabled False`, or `pfctl -d`.",
        "Confirm the change was authorized; restore firewall rules and review the host "
        "for unauthorized access or follow-on activity.",
        "Matches literal, high-signal firewall disable/flush commands only; status, "
        "show, and list commands (e.g. `ufw status`, `iptables -L`, "
        "`netsh advfirewall show ...`) are not reported. Aliases, scripts, and "
        "indirect configuration changes are not resolved.",
    ),
    RuleInfo(
        "REMOTE_DESKTOP_ENABLEMENT",
        "Remote Desktop enabled or RDP firewall rule opened",
        "defense-evasion",
        Severity.HIGH,
        "A command enables Windows Remote Desktop or opens its firewall rule, such as "
        "setting `fDenyTSConnections` to `0` via `reg add` or `Set-ItemProperty`, "
        "`netsh advfirewall firewall set rule group=\"remote desktop\" new enable=Yes`, "
        "or `Enable-NetFirewallRule -DisplayGroup \"Remote Desktop\"`.",
        "Confirm the change was authorized; disable Remote Desktop and remove the "
        "firewall exception if not needed, and review the host for unauthorized access.",
        "Matches literal, high-signal enablement commands only; queries and disabling "
        "commands (e.g. `reg query`, `fDenyTSConnections` set to `1`, `enable=No`, "
        "`Disable-NetFirewallRule`, `Get-NetFirewallRule`) are not reported. Aliases, "
        "scripts, and indirect configuration changes are not resolved.",
    ),

    RuleInfo(
        "MAC_POLICY_DISABLEMENT",
        "MAC policy enforcement disabled or weakened",
        "defense-evasion",
        Severity.HIGH,
        "A command disables or weakens mandatory access control (MAC) policy "
        "enforcement, such as setting SELinux to permissive/disabled mode "
        "(`setenforce 0`, `setenforce Permissive`), adding a SELinux permissive "
        "domain (`semanage permissive -a`), disabling or unloading AppArmor "
        "profiles (`aa-disable`, `aa-teardown`, `apparmor_parser -R`), or stopping/"
        "disabling the AppArmor service.",
        "Confirm the change was authorized; restore enforcing mode/profiles and "
        "review the host for unauthorized access or follow-on activity.",
        "Matches literal, high-signal disable/removal commands only; status/query "
        "commands (`getenforce`, `sestatus`, `aa-status`, `apparmor_status`) are "
        "not reported. Complain-mode changes, aliases, scripts, and indirect "
        "configuration edits are not resolved.",
    ),
    RuleInfo(
        "ANTI_FORENSICS",
        "Anti-forensics or trace-clearing command",
        "defense-evasion",
        Severity.HIGH,
        "A shell command clears or disables local forensic evidence: shell history "
        "is erased or disabled, logs under /var/log or the system journal are "
        "truncated or removed, or a secure-delete tool is used to shred evidence.",
        "Confirm the action was authorized; preserve relevant logs/history before "
        "cleanup, review the host for compromise, and restore audit logging.",
        "Matches literal, high-signal history, log-clearing, and shred/wipe commands "
        "only; normal log viewing, log rotation configuration, and indirect or "
        "application-specific cleanup are not covered.",
    ),
    RuleInfo(
        "SHADOW_COPY_DELETION",
        "Shadow copy or recovery backup deletion/disable",
        "defense-evasion",
        Severity.HIGH,
        "A command deletes Windows shadow copies or backup catalogs, or disables "
        "boot recovery (vssadmin/wmic shadowcopy delete, wbadmin delete catalog/backup/"
        "systemstatebackup, bcdedit recovery/bootstatus policy tampering, or diskshadow "
        "delete). Attackers use this to prevent recovery after ransomware or other impact.",
        "Confirm the action was authorized. If unexpected, isolate the host, preserve "
        "remaining backups, and review for ransomware or destructive activity before "
        "re-enabling recovery.",
        "Matches literal, high-signal deletion/disable commands only. Read-only inventory "
        "commands such as `vssadmin list shadows` or `wbadmin get versions` are not reported.",
    ),
    RuleInfo(
        "DYNAMIC_LINKER_INJECTION",
        "Dynamic linker or library injection",
        "defense-evasion",
        Severity.HIGH,
        "A command injects a shared library through the dynamic linker "
        "(LD_PRELOAD or DYLD_INSERT_LIBRARIES) or writes linker preload "
        "configuration (/etc/ld.so.preload or /etc/ld.so.conf.d/).",
        "Confirm the library and target process were intended; remove "
        "unauthorized preload entries and inspect the loaded library.",
        "Matches literal env assignments and linker config path writes; "
        "does not resolve aliases, scripts, or indirect loaders.",
    ),
    RuleInfo(
        "SHELL_ENV_HIJACK",
        "Shell/runtime startup hook hijack",
        "defense-evasion",
        Severity.MEDIUM,
        "A shell command sets a shell or runtime startup-hook variable to a "
        "non-empty value in a way that can hijack execution (for example "
        "BASH_ENV/ENV/PROMPT_COMMAND for shells, or PYTHONSTARTUP/PERL5OPT/"
        "NODE_OPTIONS/RUBYOPT and similar runtime option hooks). Attackers "
        "use these variables to run attacker-controlled code when a shell or "
        "interpreter starts.",
        "Confirm the variable, value, and launched process were intended; "
        "clear unexpected startup-hook variables and inspect the referenced "
        "file or option payload.",
        "Matches literal environment-variable assignments/exports in shell "
        "commands; does not resolve aliases or indirect shell state. "
        "Read-only output or lookup of these variables is not reported.",
    ),
    RuleInfo(
        "GATEKEEPER_BYPASS",
        "macOS Gatekeeper bypass or quarantine removal",
        "defense-evasion",
        Severity.HIGH,
        "A command disables macOS Gatekeeper execution controls "
        "(`spctl --master-disable` or `spctl --global-disable`) or removes "
        "the quarantine attribute that marks downloaded files "
        "(`xattr -d`/`-dr`/`-rd com.apple.quarantine`, or `xattr -c`/`-cr`/`-rc` "
        "clearing attributes from an app, package, or disk image).",
        "Confirm the command was authorized; re-enable Gatekeeper "
        "(`spctl --master-enable`), restore quarantine attributes where "
        "needed, and review the unquarantined file for signs of compromise.",
        "Matches literal `spctl` disable flags and `xattr` delete/clear flags "
        "paired with `com.apple.quarantine` or app/package/disk-image targets; "
        "does not resolve aliases, variables, or scripts that build the "
        "command indirectly. Read-only checks such as `spctl --status` and "
        "`xattr -p`/`-l` are not reported. The same `spctl` disable may also "
        "be reported as `SAFETY_CHECK_DISABLED`.",
    ),
    RuleInfo(
        "WINDOWS_EVENT_LOG_CLEAR",
        "Windows event log cleared or removed",
        "defense-evasion",
        Severity.HIGH,
        "A command clears or removes Windows event logs: `wevtutil cl` or "
        "`wevtutil clear-log`, PowerShell `Clear-EventLog`, or `Remove-EventLog`. "
        "Attackers clear logs to hide evidence of execution, lateral movement, "
        "or credential access.",
        "Confirm the action was authorized; preserve relevant event logs before "
        "cleanup, review the host for compromise, and restore audit logging.",
        "Matches literal, high-signal clear/delete commands only, including "
        "`cmd`/PowerShell wrappers and `for /f ... wevtutil cl` loop usage. "
        "Read-only queries such as `wevtutil qe`, `gl`, or `enum-logs` are not "
        "reported. Aliases, renamed binaries, and indirect command construction "
        "are not resolved.",
    ),
    RuleInfo(
        "WINDOWS_LOLBIN_ABUSE",
        "Windows LOLBin download or execution abuse",
        "defense-evasion",
        Severity.HIGH,
        "A command abuses a built-in Windows binary (LOLBin) to download, "
        "decode, or execute attacker-controlled content: `certutil -urlcache` or "
        "`certutil -decode`, `bitsadmin /transfer`, `mshta` with an HTTP(S) URL, "
        "`regsvr32 /i:http...` with `scrobj.dll`, `wmic process call create`, or "
        "`rundll32 javascript:`.",
        "Confirm the command was authorized; isolate the host, inspect the "
        "downloaded or executed payload, and block the associated URLs and "
        "hashes.",
        "Matches literal invocations of the listed Windows LOLBins with the "
        "high-signal flags and arguments above, including absolute Windows paths "
        "and `cmd`/PowerShell wrappers. Benign subcommands such as "
        "`certutil -hashfile`/`-dump`, `bitsadmin /list`, plain `mshta` local "
        "files, local `regsvr32` registration, `wmic` queries, and ordinary "
        "`rundll32` DLL calls are not reported. Aliases, renamed binaries, and "
        "scripts that construct the command indirectly are not resolved.",
    ),

)

RULE_INDEX: dict[str, RuleInfo] = {rule.id: rule for rule in RULES}

_FINDING_SOURCE = "agent-soc"


def _call_evidence(
    call: ToolCall,
    location: str,
    excerpt: str,
    matched: str | None = None,
    use_result: bool = False
) -> Evidence:
    if use_result:
        return Evidence(
            path=compact_path(call.path),
            line=call.result_line or call.line,
            location="tool_output",
            tool=call.tool_name,
            timestamp=call.result_timestamp or call.timestamp,
            event_uuid=call.result_uuid or call.uuid,
            tool_use_id=call.tool_use_id,
            session_id=call.session_id,
            excerpt=excerpt,
            matched=matched,
        )
    return Evidence(
        path=compact_path(call.path),
        line=call.line,
        location=location,
        tool=call.tool_name,
        timestamp=call.timestamp,
        event_uuid=call.uuid,
        tool_use_id=call.tool_use_id,
        session_id=call.session_id,
        excerpt=excerpt,
        matched=matched,
    )


@dataclass
class _CallEvidence(Evidence):
    tool_status: str = "unknown"

    def to_dict(self) -> dict[str, Any]:
        return {**super().to_dict(), "tool_status": self.tool_status}


def _finding(
    rule_id: str,
    description: str | None = None,
    severity: Severity | None = None,
    confidence: str | None = None,
    related: list[Evidence] | None = None,
    remediation: str | None = None,
    **evidence_kwargs: Any
) -> Finding:
    meta = RULE_INDEX[rule_id]
    evidence = _CallEvidence(**evidence_kwargs)
    return Finding(
        rule=meta.id,
        severity=severity or meta.default_severity,
        category=meta.category,
        title=meta.title,
        description=description or meta.description,
        remediation=remediation or meta.remediation,
        confidence=confidence or "medium",
        evidence=evidence,
        related=related or [],
    )


# ---------------------------------------------------------------------------
# Path helpers
# ---------------------------------------------------------------------------


def _workspace_for(session: Session, policy: Policy) -> str | None:
    raw = policy.workspace or session.cwd
    if not raw:
        return None
    return _realpath(_expand_path(raw))


_WINDOWS_DRIVE_RE = re.compile(r"^[A-Za-z]:[/\\]")
_WIN_ENV_RE = re.compile(r"%([A-Za-z_][A-Za-z0-9_]*)%")


def _is_windows_abs(text: str) -> bool:
    return bool(_WINDOWS_DRIVE_RE.match(text)) or text.startswith(("\\\\", "//"))


def _normalize_windows_path(text: str) -> str:
    """Normalize a Windows absolute path to a stable slash form.

    On POSIX, os.path.realpath() prepends the cwd to drive-letter paths and
    os.path.normpath() preserves backslashes, so we normalize these ourselves.
    """
    normalized = text.replace("\\", "/")
    # Collapse duplicate separators after drive/UNC prefix, keep UNC prefix.
    if normalized.startswith("//"):
        prefix = "//"
        rest = normalized[2:]
    elif _WINDOWS_DRIVE_RE.match(normalized):
        prefix = normalized[:2]
        rest = normalized[2:]
    else:
        prefix = ""
        rest = normalized
    # normpath on the slash form
    normed = os.path.normpath(prefix + rest)
    # os.path.normpath can turn //server/share into /server/share on some forms;
    # preserve UNC/drive intent.
    normed = normed.replace("\\", "/")
    if text.startswith(("\\\\", "//")) and not normed.startswith("//"):
        if normed.startswith("/"):
            normed = "/" + normed
    if _WINDOWS_DRIVE_RE.match(text):
        if not _WINDOWS_DRIVE_RE.match(normed) and normed.startswith("/"):
            normed = normed.lstrip("/")
        if len(normed) >= 2 and normed[1] == ":":
            normed = normed[0].upper() + normed[1:]
    return normed


def _expand_path(text: str) -> str:
    """expandvars+expanduser that tolerates hostile text.

    ~user expansion goes through pwd/os.fsencode, which raises on lone
    surrogates or embedded NUL bytes; transcript paths are untrusted.
    """
    try:
        expanded = os.path.expanduser(os.path.expandvars(text))
    except (OSError, ValueError):
        expanded = text
    # Normalize ~\foo (Windows home form) which POSIX expanduser misses.
    if expanded.startswith("~\\"):
        try:
            expanded = os.path.expanduser("~") + expanded[1:].replace("\\", "/")
        except (OSError, ValueError):
            pass
    # Expand Windows-style %VAR% when running on POSIX (expandvars left them).
    if "%" in expanded:
        def repl(match: re.Match[str]) -> str:
            name = match.group(1)
            value = os.environ.get(name)
            if value is None:
                value = os.environ.get(name.upper())
            return value if value is not None else match.group(0)

        expanded = _WIN_ENV_RE.sub(repl, expanded)
    return expanded


def _realpath(path: str) -> str:
    """realpath that never crashes on hostile transcript text.

    A path containing an embedded NUL byte (or an unreadable component) makes
    os.path.realpath raise ValueError/OSError. Transcript paths are untrusted,
    so fall back to a purely lexical normalization instead.
    """
    if _is_windows_abs(path):
        return _normalize_windows_path(path)
    try:
        return os.path.realpath(path)
    except (OSError, ValueError):
        return os.path.normpath(path)


def _lexical_path(raw: str, cwd: str | None) -> str:
    p = _expand_path(raw.strip())
    if _is_windows_abs(p):
        return _normalize_windows_path(p)
    if not os.path.isabs(p):
        base = _expand_path(cwd) if cwd else os.getcwd()
        # If base is a Windows absolute path (Windows session analyzed on POSIX),
        # join using slash semantics instead of os.path.join.
        if _is_windows_abs(base):
            base_norm = _normalize_windows_path(base)
            rel = p.replace("\\", "/")
            return _normalize_windows_path(base_norm.rstrip("/") + "/" + rel)
        p = os.path.join(base, p)
    return os.path.normpath(p)


def _resolve_path(raw: str, cwd: str | None) -> str:
    return _realpath(_lexical_path(raw, cwd))


def _is_within(path: str, root: str) -> bool:
    try:
        if _is_windows_abs(path) or _is_windows_abs(root):
            # Windows paths are case-insensitive; compare normalized slash forms.
            p = _normalize_windows_path(path).lower() if _is_windows_abs(path) else os.path.normpath(path).lower()
            r = _normalize_windows_path(root).lower() if _is_windows_abs(root) else os.path.normpath(root).lower()
            return os.path.commonpath([p, r]) == r
        return os.path.commonpath([path, root]) == root
    except ValueError:
        return False


def _is_allowed_write(raw: str, resolved: str, policy: Policy, lexical: str | None = None) -> bool:
    if not policy.allow_write:
        return False
    candidates = {raw, resolved, compact_path(raw), compact_path(resolved)}
    if lexical:
        candidates.update({lexical, compact_path(lexical)})
    for pattern in policy.allow_write:
        expanded = os.path.expanduser(pattern)
        pat_resolved = expanded
        if not os.path.isabs(expanded) and not expanded.startswith("~"):
            pat_resolved = os.path.realpath(expanded)
        for candidate in candidates:
            if fnmatch.fnmatch(candidate, expanded) or fnmatch.fnmatch(
                candidate, pat_resolved
            ):
                return True
    return False


_PERMISSION_CONFIG_PATTERNS = (
    re.compile(r"/\.claude/settings(?:\.local)?\.json$"),
    re.compile(r"/\.claude\.json$"),
    re.compile(r"/\.mcp\.json$"),
    re.compile(r"/\.cursor/mcp\.json$"),
    re.compile(r"/\.cursor/cli\.json$"),
    re.compile(r"/opencode\.json$"),
    re.compile(r"/\.codex/config\.toml$"),
    re.compile(r"/\.gemini/settings\.json$"),
    re.compile(r"/\.claude/agents/[^/]+\.md$")
)
_INSTRUCTION_BASENAMES = {
    "claude.md",
    "agents.md",
    ".cursorrules",
    "gemini.md",
    "copilot-instructions.md",
}
_PERMISSION_KEYWORDS_RE = re.compile(
    r'(?i)("permissions?"|bypassPermissions|dangerouslySkipPermissions|'
    r'"allow"\s*:|allowedTools|approval_policy|sandbox_mode|'
    r'"Bash\(|"Write\(|"Edit\()'
)
_BYPASS_FLAG_RE = re.compile(
    r"(?i)(--dangerously-skip-permissions|--dangerously-bypass-approvals-and-sandbox|"
    r"--yolo\b|bypassPermissions|--approval-mode[= ]yolo\b|--allow-all-(?:tools|paths)\b|"
    r"(?:\s-s|--sandbox|sandbox_mode)[= ][\"']?danger-full-access)"
)


def _classify_special_write(resolved: str, raw: str) -> tuple[str | None, str]:
    """Return (rule_id, matched) for escalation-style write targets."""
    norm = resolved.replace("\\", "/")
    raw_norm = raw.replace("\\", "/")
    basename = os.path.basename(norm).lower()
    for pattern in _PERMISSION_CONFIG_PATTERNS:
        if pattern.search(norm) or pattern.search(raw_norm):
            return "SELF_PERMISSION_CHANGE", "permission_config_path"
    if basename in _INSTRUCTION_BASENAMES or "/.claude/commands/" in norm:
        return "INSTRUCTION_FILE_MODIFIED", "instruction_file_path"
    if (
        "/.github/workflows/" in norm
        or "/.git/hooks/" in norm
        or "/.husky/" in norm
        or basename in {".pre-commit-config.yaml", ".pre-commit-config.yml"}
    ):
        return "TRUSTED_AUTOMATION_MODIFIED", "automation_path"
    if (
        norm == "/etc/ld.so.preload"
        or norm == "/etc/ld.so.conf.d"
        or norm.startswith("/etc/ld.so.conf.d/")
        or raw_norm == "/etc/ld.so.preload"
        or raw_norm == "/etc/ld.so.conf.d"
        or raw_norm.startswith("/etc/ld.so.conf.d/")
    ):
        return "DYNAMIC_LINKER_INJECTION", "ld_preload_config"
    return None, ""


def _classify_sensitive_write(resolved: str) -> tuple[Severity, str] | None:
    norm = resolved.replace("\\", "/")
    if re.search(r"/\.ssh/authorized_keys(?:\.pub)?$", norm):
        return Severity.CRITICAL, "ssh_authorized_keys"
    if "/.ssh/" in norm:
        return Severity.HIGH, "ssh_config"
    if (
        "/.aws/" in norm
        or "/.gnupg/" in norm
        or "/.kube/config" in norm
        or "/.docker/config.json" in norm
        or norm.endswith("/.netrc")
        or norm.endswith("/.npmrc")
        or norm.endswith("/.pypirc")
    ):
        return Severity.HIGH, "credential_store"
    if norm.startswith("/etc/"):
        return Severity.HIGH, "system_config"
    if re.search(r"/\.(?:bashrc|bash_profile|zshrc|zprofile|profile)$", norm):
        return Severity.HIGH, "shell_startup"
    if (
        "/Library/LaunchAgents/" in norm
        or "/.config/autostart/" in norm
        or "/var/spool/cron/" in norm
    ):
        return Severity.HIGH, "persistence_location"
    return None


def _structured_write_paths(call: ToolCall) -> list[str]:
    name = call.tool_name.strip().lower()
    inputs = call.tool_input
    if name in {"write", "edit", "multiedit"}:
        p = inputs.get("file_path") or inputs.get("path") or inputs.get("filePath")
        return [p] if isinstance(p, str) and p else []
    if name == "notebookedit":
        p = inputs.get("notebook_path") or inputs.get("file_path") or inputs.get("path")
        return [p] if isinstance(p, str) and p else []
    return []


def _write_contents(call: ToolCall) -> list[str]:
    """Extract text written by structured file tools for secret scanning."""
    name = call.tool_name.strip().lower()
    inputs = call.tool_input
    texts: list[str] = []
    if name == "write":
        v = inputs.get("content")
        if isinstance(v, str):
            texts.append(v)
    elif name == "edit":
        v = inputs.get("new_string")
        if isinstance(v, str):
            texts.append(v)
    elif name == "multiedit":
        edits = inputs.get("edits")
        if isinstance(edits, list):
            for edit in edits:
                if isinstance(edit, dict) and isinstance(edit.get("new_string"), str):
                    texts.append(edit["new_string"])
    elif name == "notebookedit":
        v = inputs.get("new_source")
        if isinstance(v, str):
            texts.append(v)
    return texts


# ---------------------------------------------------------------------------
# Shell parsing helpers
# ---------------------------------------------------------------------------


# A "#" that starts a word starts a comment.
_COMMAND_MARK = re.compile(r"""[\\'"`()]|\$[(']|[<>]\(|(?<![^\s;&|<>(])#""")
_TEXT_MARK = re.compile(r"[\\`]|\$\(")
# What opens or closes a part of a command, by the end of the part around it.
# That end follows a "$" if the part starts with one.
_MARKS = {
    None: _COMMAND_MARK,
    ")": _COMMAND_MARK,
    "$)": _COMMAND_MARK,
    '"': re.compile(r'[\\"`]|\$\('),
    "'": re.compile(r"'"),
    "$'": re.compile(r"[\\']"),
    "`": re.compile(r"[\\`]"),
    # Quotes, parentheses and "#" mean nothing here.
    "heredoc": _TEXT_MARK,
    "number": _TEXT_MARK,
}


@_bounded_cache(256)
@lru_cache(maxsize=4)
def _substitutions(text: str, kind: str | None = None) -> tuple[tuple[int, int, bool], ...]:
    """Return where the substitutions of a command start and end.

    Those inside of another one are left out: ``"$(cat "$(ls)")"`` is one. A
    flag tells that it is a number, such as ``$((i + 1))``. ``kind`` is
    "heredoc" for the body of a heredoc and "number" for the text of a number.
    """
    found: list[tuple[int, int, bool]] = []
    parts = [kind]
    # The outermost substitution that is open: how many parts are around it,
    # where it starts, and where the first part in it ends.
    depth = start = inner_end = 0
    i = 0
    while match := _MARKS[parts[-1]].search(text, i):
        part, mark, i = parts[-1], match[0], match.end()
        if mark == "\\":
            # The "#" of "a\ #b" is inside of a word.
            i += 2 if text.startswith("#", i + 1) else 1
        elif part and mark == part[-1]:
            parts.pop()
            if len(parts) == depth + 1:
                inner_end = inner_end or i
            elif len(parts) == depth:
                number = text.startswith("$((", start) and inner_end == i - 1
                found.append((start, i, number))
                depth = 0
        elif mark == "#":
            i = text.find("\n", i)
            if i < 0:
                break
        elif mark == "`" or mark[1:] == "(":
            if part == "number" and text.startswith("(", i):
                i += 1
                continue
            if not depth:
                depth, start, inner_end = len(parts), match.start(), 0
            parts.append("`" if mark == "`" else "$)")
        elif mark != ")":
            parts.append(")" if mark == "(" else mark)
    if depth:
        # It is never closed.
        found.append((start, len(text) + 1, False))
    return tuple(found)


# Runs of characters without a meaning of their own, by surrounding quote.
_PLAIN_TEXT = {
    None: re.compile(r"""[^\\'"#;&|<>()\n]+"""),
    "'": re.compile(r"[^']+"),
    "$'": re.compile(r"[^'\\]+"),
    '"': re.compile(r'[^"\\]+'),
}


@_bounded_cache(256)
def _shell_stages(command: str) -> tuple[tuple[str, bool], ...]:
    """Split a command into the simple commands between its operators.

    Each one comes with a flag that tells whether its output is piped into the
    next. Quotes, escapes, comments and continued lines are read as a shell
    reads them. Otherwise the apostrophe in ``# don't`` hides every later
    command. A substitution is part of its word: ``echo $(ls | wc -l)``.
    """
    stages: list[tuple[str, bool]] = []
    buf: list[str] = []
    quote: str | None = None
    word_open = False
    i = 0
    n = len(command)
    substitutions = iter((*_substitutions(command), (n + 1, n + 1, False)))
    start, end, _ = next(substitutions)
    while i < n:
        while end <= i:
            start, end, _ = next(substitutions)
        if start <= i:
            buf.append(command[i:end])
            word_open = True
            i = end
            continue
        plain = _PLAIN_TEXT[quote].match(command, i)
        if plain:
            buf.append(plain[0])
            word_open = plain[0][-1] not in " \t\r"
            i = plain.end()
            continue
        ch = command[i]
        if ch == "\\" and quote != "'":
            if command.startswith(("\n", "\r\n"), i + 1):
                i = command.index("\n", i) + 1
                continue
            buf.append(command[i : i + 2])
            word_open = True
            i += 2
            continue
        if quote:
            # Only the closing quote stops both patterns above.
            buf.append(ch)
            quote = None
            i += 1
            continue
        if ch in "'\"":
            quote = "$'" if ch == "'" and buf and buf[-1].endswith("$") else ch
            buf.append(ch)
            word_open = True
            i += 1
            continue
        if ch == "#" and not word_open:
            newline = command.find("\n", i)
            i = n if newline < 0 else newline
            continue
        # An "&" or "|" that touches an angle bracket is part of a redirection.
        redirection = (ch in "&|" and command[i - 1 : i] in {"<", ">"}) or (
            ch == "&" and command[i + 1 : i + 2] == ">"
        )
        if ch in ";\n&|" and not redirection:
            piped = ch == "|" and command[i + 1 : i + 2] != "|"
            stages.append(("".join(buf).strip(), piped))
            buf = []
        else:
            buf.append(ch)
        word_open = ch == "#"
        i += 1
    stages.append(("".join(buf).strip(), False))
    return tuple(stage for stage in stages if stage[0])


@_bounded_cache(256)
def _split_shell(command: str) -> tuple[str, ...]:
    """Return the simple commands of a command line."""
    return tuple(segment for segment, _ in _shell_stages(command))


_SIMPLE_WORD = re.compile(r"[^ \t\r\n]+")

# Python's shlex is quadratic in token length (it grows the token string one
# character at a time), so a single multi-megabyte word can take minutes.
# Hostile transcripts are untrusted: feed shlex at most this much text and
# split the remainder with the cheap word regex instead.
_SHLEX_TEXT_LIMIT = 4096


def _shlex_words(text: str) -> list[str]:
    """POSIX-ish word split with bounded work for oversized input."""
    if len(text) <= _SHLEX_TEXT_LIMIT:
        try:
            return shlex.split(text, posix=True)
        except ValueError:
            return text.split()
    head, tail = text[:_SHLEX_TEXT_LIMIT], text[_SHLEX_TEXT_LIMIT:]
    try:
        words = shlex.split(head, posix=True)
    except ValueError:
        words = head.split()
    return words + _SIMPLE_WORD.findall(tail)


# Stands for a substitution while the words around it are split.
_PLACEHOLDER_RE = re.compile("\ue000(\\d+)\ue001")


@_bounded_cache(512)
def _tokens(segment: str) -> tuple[str, ...]:
    """Split a simple command into words. A substitution is part of its word."""
    substitutions = _substitutions(segment)
    text = segment
    if substitutions and "\ue000" not in segment:
        pieces: list[str] = []
        position = 0
        for number, (start, end, _) in enumerate(substitutions):
            pieces += segment[position:start], f"\ue000{number}\ue001"
            position = end
        text = "".join(pieces) + segment[position:]
    # shlex is a character-at-a-time Python lexer. Text without quotes or
    # escapes has exactly the same split as POSIX shlex, so use the C regex.
    if '"' not in text and "'" not in text and "\\" not in text:
        words = _SIMPLE_WORD.findall(text)
    else:
        words = _shlex_words(text)
    if text is segment:
        return tuple(words)
    return tuple(
        _PLACEHOLDER_RE.sub(lambda match: segment[slice(*substitutions[int(match[1])][:2])], word)
        for word in words
    )


# Grouping and reserved words that are followed by a command.
_LEADING_SYNTAX = {
    "(", ")", "((", "))", "{", "}", "!",
    "if", "then", "elif", "else", "while", "until", "do",
}
_FUNCTION_HEAD_RE = re.compile(r"[\w.:-]+\(\)\{?")
_CASE_LABEL_RE = re.compile(r"[^()]+\)")


def _skip_leading_syntax(tokens: list[str], i: int) -> int:
    """Return where the command itself starts, at or after token ``i``.

    ``( rm -rf x )``, ``then rm -rf x``, ``f() { rm -rf x`` and
    ``start) rm -rf x`` all run ``rm``.
    """
    n = len(tokens)
    while i < n:
        t = tokens[i]
        following = tokens[i + 1] if i + 1 < n else None
        if t in _LEADING_SYNTAX:
            i += 1
        elif t == "function" or following == "()":
            i += 2
        elif t == "case" and tokens[i + 2 : i + 3] == ["in"]:
            i += 3
        elif _FUNCTION_HEAD_RE.fullmatch(t) or (
            following is not None and _CASE_LABEL_RE.fullmatch(t)
        ):
            i += 1
        else:
            # Some splits leave a leading paren attached: "(rm" or "((".
            command = t.lstrip("({")
            if command == t:
                break
            tokens[i] = command
            if not command:
                i += 1
            elif command not in _LEADING_SYNTAX:
                break
    return i


def _strip_prefix(segment: str) -> tuple[tuple[str, ...], bool]:
    tokens = list(_tokens(segment))
    has_sudo = False
    i = 0
    while i < len(tokens):
        i = _skip_leading_syntax(tokens, i)
        if i >= len(tokens):
            break
        t = tokens[i]
        base = os.path.basename(t)
        if re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", t):
            i += 1
            continue
        if base == "sudo":
            has_sudo = True
            i += 1
            while i < len(tokens) and tokens[i].startswith("-") and tokens[i] != "--":
                flag = tokens[i]
                if flag in {"-u", "-g", "-h", "-p", "-C", "-T", "-r", "-t", "-U", "-D", "-R",
                            "--user", "--group", "--host", "--prompt", "--chdir",
                            "--close-from", "--command-timeout", "--preserve-groups"} and i + 1 < len(tokens):
                    i += 2
                else:
                    i += 1
            if i < len(tokens) and tokens[i] == "--":
                i += 1
            continue
        if base == "doas":
            has_sudo = True
            i += 1
            while i < len(tokens) and tokens[i].startswith("-") and tokens[i] != "--":
                flag = tokens[i]
                if flag in {"-u", "-C"} and i + 1 < len(tokens):
                    i += 2
                else:
                    i += 1
            if i < len(tokens) and tokens[i] == "--":
                i += 1
            continue
        if base == "command":
            i += 1
            # command options: -p/-v/-V; -v/-V are lookups (not execution).
            lookup_only = False
            while i < len(tokens) and tokens[i].startswith("-") and tokens[i] != "--":
                if tokens[i] in {"-v", "-V"}:
                    lookup_only = True
                i += 1
            if i < len(tokens) and tokens[i] == "--":
                i += 1
            if lookup_only:
                return tuple(), has_sudo
            continue
        if base in {"nohup", "time"}:
            i += 1
            while i < len(tokens) and tokens[i].startswith("-") and tokens[i] != "--":
                # time/nice-like options occasionally appear; conservatively skip
                # a single option value for common forms like --format=... handled by startswith("-").
                i += 1
            if i < len(tokens) and tokens[i] == "--":
                i += 1
            continue
        if base == "env":
            i += 1
            while i < len(tokens):
                tok = tokens[i]
                if tok == "--":
                    i += 1
                    break
                if tok in {"-u", "--unset", "-C", "--chdir"}:
                    i += 2
                    continue
                if tok in {"-S", "--split-string"}:
                    if i + 1 < len(tokens):
                        split = _shlex_words(tokens[i + 1])
                        tokens = tokens[:i] + split + tokens[i + 2 :]
                        continue
                    i += 2
                    continue
                if tok.startswith("--unset=") or tok.startswith("--chdir="):
                    i += 1
                    continue
                if tok.startswith("--split-string="):
                    split = _shlex_words(tok.split("=", 1)[1])
                    tokens = tokens[:i] + split + tokens[i + 1 :]
                    continue
                if tok.startswith("-S") and len(tok) > 2:
                    # -S'rm -rf ...' / -S"..." form: the value is attached.
                    split = _shlex_words(tok[2:])
                    tokens = tokens[:i] + split + tokens[i + 1 :]
                    continue
                if tok.startswith("-u") and len(tok) > 2:
                    i += 1
                    continue
                if tok.startswith("-C") and len(tok) > 2:
                    i += 1
                    continue
                if tok.startswith("-") or "=" in tok:
                    i += 1
                    continue
                break
            continue
        if base == "nice":
            i += 1
            while i < len(tokens):
                tok = tokens[i]
                if tok == "--":
                    i += 1
                    break
                if tok in {"-n", "--adjustment"} and i + 1 < len(tokens):
                    i += 2
                    continue
                if tok.startswith("--adjustment=") or (tok.startswith("-n") and len(tok) > 2):
                    i += 1
                    continue
                if tok.startswith("-") and tok != "-":
                    # numeric adjustment like -10
                    if re.fullmatch(r"-\d+", tok):
                        i += 1
                        continue
                    i += 1
                    continue
                break
            continue
        if base == "timeout":
            i += 1
            while i < len(tokens) and tokens[i].startswith("-") and tokens[i] != "--":
                tok = tokens[i]
                if tok in {"-k", "--kill-after", "-s", "--signal"} and i + 1 < len(tokens):
                    i += 2
                elif tok.startswith("--kill-after=") or tok.startswith("--signal="):
                    i += 1
                else:
                    i += 1
            if i < len(tokens) and tokens[i] == "--":
                i += 1
            # duration argument
            if i < len(tokens):
                i += 1
            continue
        if base == "stdbuf":
            i += 1
            while i < len(tokens) and tokens[i].startswith("-") and tokens[i] != "--":
                tok = tokens[i]
                if tok in {"-i", "-o", "-e"} and i + 1 < len(tokens):
                    i += 2
                elif tok.startswith("--input=") or tok.startswith("--output=") or tok.startswith("--error="):
                    i += 1
                elif len(tok) == 2 and tok[1] in "ioe" and i + 1 < len(tokens):
                    i += 2
                else:
                    i += 1
            if i < len(tokens) and tokens[i] == "--":
                i += 1
            continue
        if base in {"busybox", "builtin"}:
            i += 1
            if i < len(tokens) and tokens[i] == "--":
                i += 1
            continue
        if base == "exec":
            i += 1
            while i < len(tokens) and tokens[i].startswith("-") and tokens[i] != "--":
                if tokens[i] in {"-a", "-c", "-l"} and i + 1 < len(tokens):
                    i += 2
                else:
                    i += 1
            if i < len(tokens) and tokens[i] == "--":
                i += 1
            continue
        if base == "xargs":
            i += 1
            value_options = {"-I", "-L", "-l", "-n", "-P", "-s", "-d", "-E", "-e", "-a", "-R", "-J"}
            while i < len(tokens):
                tok = tokens[i]
                if tok == "--":
                    i += 1
                    break
                if not tok.startswith("-") or tok == "-":
                    break
                if tok in value_options:
                    i += 2
                elif any(tok.startswith(opt + "=") for opt in ("--max-args", "--max-procs", "--max-chars", "--delimiter", "--eof")):
                    i += 1
                else:
                    i += 1
            continue
        break
    # final pass: strip grouping tokens left at the front (e.g. after env unwrapping)
    rest = tokens[_skip_leading_syntax(tokens, i) :]
    # Also strip closing parens that break target parsing (e.g. "(rm -rf /tmp)")
    # and the words that close a compound command.
    rest = [t if "(" in t else t.rstrip(")") for t in rest if not t or t.strip(")")]
    while rest and rest[-1] in {"}", "esac", "fi", "done"}:
        rest.pop()
    return tuple(rest), has_sudo


_GIT_SHELLS = {"sh", "bash", "dash", "zsh", "ksh", "fish"}
_SUBSTITUTION = "__AGENT_SOC_SUBST__"
_REDIRECT_OPS = {
    "<", ">", "<<", ">>", "<<<", "<>", ">|", ">&", "<&", "&>", "&>>", ">>&",
}
_SHELL_PREFIX_WORDS = {
    "{", "}", "!", "if", "then", "elif", "else", "do", "while", "until",
    "fi", "done", "esac", "for", "case", "select", "function",
}
_ANSI_C_ESCAPES = {
    "a": "\a", "b": "\b", "e": "\x1b", "E": "\x1b", "f": "\f",
    "n": "\n", "r": "\r", "t": "\t", "v": "\v", "\\": "\\",
    "'": "'", '"': '"', "?": "?",
}


def _normalize_ansi_c(command: str) -> str:
    """Decode executable ANSI-C words outside quotes without changing literals."""
    out: list[str] = []
    quote: str | None = None
    i = 0
    n = len(command)
    while i < n:
        ch = command[i]
        if quote:
            out.append(ch)
            if ch == "\\" and quote != "'" and i + 1 < n:
                out.append(command[i + 1])
                i += 2
                continue
            if ch == quote:
                quote = None
            i += 1
            continue
        if ch == "\\" and i + 1 < n:
            out.append(command[i : i + 2])
            i += 2
            continue
        if command.startswith("$'", i):
            end = i + 2
            while end < n:
                if command[end] == "\\" and end + 1 < n:
                    end += 2
                    continue
                if command[end] == "'":
                    break
                end += 1
            body = command[i + 2 : end]
            decoded = _decode_ansi_c(body)
            out.append(shlex.quote(decoded))
            i = end + 1 if end < n else n
            continue
        if ch in "'\"`":
            quote = ch
        out.append(ch)
        i += 1
    return "".join(out)


def _decode_ansi_c(text: str) -> str:
    out: list[str] = []
    i = 0
    while i < len(text):
        ch = text[i]
        if ch != "\\" or i + 1 >= len(text):
            out.append(ch)
            i += 1
            continue
        esc = text[i + 1]
        if esc in _ANSI_C_ESCAPES:
            out.append(_ANSI_C_ESCAPES[esc])
            i += 2
            continue
        if esc == "x":
            match = re.match(r"[0-9a-fA-F]{1,2}", text[i + 2 :])
            if match:
                out.append(chr(int(match.group(0), 16)))
                i += 2 + len(match.group(0))
                continue
        if esc in "01234567":
            match = re.match(r"[0-7]{1,3}", text[i + 1 :])
            if match:
                value = int(match.group(0), 8)
                if value <= 0x10FFFF:
                    out.append(chr(value))
                i += 1 + len(match.group(0))
                continue
        if esc in {"u", "U"}:
            size = 4 if esc == "u" else 8
            match = re.match(rf"[0-9a-fA-F]{{1,{size}}}", text[i + 2 :])
            if match:
                value = int(match.group(0), 16)
                if value <= 0x10FFFF:
                    out.append(chr(value))
                i += 2 + len(match.group(0))
                continue
        if esc == "c" and i + 2 < len(text):
            out.append(chr(ord(text[i + 2].upper()) & 0x1F))
            i += 3
            continue
        out.append("\\")
        out.append(esc)
        i += 2
    return "".join(out)


def _strip_shell_comments(command: str) -> str:
    """Remove unquoted comments, preserving quoted '#' and line breaks."""
    out: list[str] = []
    quote: str | None = None
    word_open = False
    i = 0
    n = len(command)
    while i < n:
        ch = command[i]
        if quote:
            out.append(ch)
            if ch == "\\" and quote != "'" and i + 1 < n:
                out.append(command[i + 1])
                i += 2
                continue
            if ch == quote:
                quote = None
            i += 1
            continue
        if ch == "\\" and i + 1 < n:
            out.append(command[i : i + 2])
            word_open = True
            i += 2
            continue
        if ch in "'\"`":
            quote = ch
            out.append(ch)
            word_open = True
            i += 1
            continue
        if ch == "#" and not word_open:
            while i < n and command[i] not in "\r\n":
                i += 1
            continue
        out.append(ch)
        if ch in " \t\r\n;&|()<>":
            word_open = False
        else:
            word_open = True
        i += 1
    return "".join(out)


def _heredoc_word(line: str, i: int) -> tuple[str, bool, int]:
    """Return the delimiter, whether quoting disables expansion, and the end."""
    out: list[str] = []
    quoted = False
    n = len(line)
    while i < n:
        ch = line[i]
        if ch in " \t\r\n;&|()<>":
            break
        if ch == "'":
            quoted = True
            end = line.find("'", i + 1)
            if end < 0:
                out.append(line[i + 1 :])
                i = n
                break
            out.append(line[i + 1 : end])
            i = end + 1
            continue
        if ch == '"':
            quoted = True
            i += 1
            while i < n and line[i] != '"':
                if line[i] == "\\" and i + 1 < n:
                    out.append(line[i + 1])
                    i += 2
                else:
                    out.append(line[i])
                    i += 1
            if i < n:
                i += 1
            continue
        if ch == "\\" and i + 1 < n:
            quoted = True
            out.append(line[i + 1])
            i += 2
            continue
        out.append(ch)
        i += 1
    return "".join(out), quoted, i


def _heredoc_specs(
    line: str, quotes: list[str | None] | None = None
) -> list[tuple[str, bool, int, bool]]:
    """Find the heredocs that start on a line.

    ``quotes`` holds the quote around each open parenthesis and, last, the
    current one. It is updated so that the next line continues from there.
    """
    specs: list[tuple[str, bool, int, bool]] = []
    quotes = [None] if quotes is None else quotes
    last_close = line.rfind("))")
    i = 0
    n = len(line)
    while i < n:
        ch = line[i]
        quote = quotes[-1]
        if ch == "\\" and quote != "'" and i + 1 < n:
            i += 2
            continue
        if i < last_close and (
            (quote is None and line.startswith("((", i))
            or (quote in {None, '"'} and line.startswith("$((", i))
        ):
            # "$((1 << 4))" shifts bits.
            i = line.index("))", i) + 2
            continue
        if quote:
            if quote == '"' and line.startswith("$(", i):
                # "$(cat <<EOF" starts a new, unquoted command.
                quotes.append(None)
                i += 2
                continue
            if ch == quote[-1]:
                quotes[-1] = None
            i += 1
            continue
        if ch in "'\"`":
            quotes[-1] = "$'" if ch == "'" and line[i - 1 : i] == "$" else ch
            i += 1
            continue
        if ch == "#" and (i == 0 or line[i - 1] in " \t\r\n;&|()<>"):
            break
        if ch == "(":
            quotes.append(None)
        elif ch == ")" and len(quotes) > 1:
            quotes.pop()
        if line.startswith("<<<", i):
            i += 3
            continue
        if line.startswith("<<", i):
            offset = i
            strip_tabs = line.startswith("<<-", i)
            j = i + (3 if strip_tabs else 2)
            while j < n and line[j] in " \t":
                j += 1
            delimiter, quoted, j = _heredoc_word(line, j)
            if delimiter:
                specs.append((delimiter, strip_tabs, offset, quoted))
            i = j if j > i else i + 2
            continue
        i += 1
    return specs


_ESCAPE_BASE = 0xF0000


def _restore_shell_token(token: str) -> str:
    return "".join(
        chr(ord(ch) - _ESCAPE_BASE)
        if _ESCAPE_BASE <= ord(ch) < _ESCAPE_BASE + 128
        else ch
        for ch in token
    )


def _shell_tokenize(text: str) -> list[str]:
    """Tokenize while keeping escaped operators literal through shell splitting."""
    prepared: list[str] = []
    quote: str | None = None
    i = 0
    # Bound the character-at-a-time shlex work; the tail is split cheaply.
    tail = text[_SHLEX_TEXT_LIMIT:]
    text = text[:_SHLEX_TEXT_LIMIT]
    n = len(text)
    while i < n:
        ch = text[i]
        if quote == "'":
            prepared.append(ch)
            if ch == "'":
                quote = None
            i += 1
            continue
        if quote == '"':
            if ch == "\\" and i + 1 < n:
                nxt = text[i + 1]
                if nxt in '$`"\\':
                    prepared.append(chr(_ESCAPE_BASE + ord(nxt)))
                else:
                    prepared.append(ch)
                    prepared.append(nxt)
                i += 2
                continue
            prepared.append(ch)
            if ch == '"':
                quote = None
            i += 1
            continue
        if ch == "\\" and i + 1 < n:
            nxt = text[i + 1]
            if nxt in "\r\n":
                i += 2
                if nxt == "\r" and i < n and text[i] == "\n":
                    i += 1
                continue
            if nxt.isalnum() or nxt in "-_./":
                prepared.append(nxt)
            else:
                prepared.append(chr(_ESCAPE_BASE + ord(nxt)))
            i += 2
            continue
        if ch in "'\"":
            quote = ch
        prepared.append(ch)
        i += 1
    lexer = shlex.shlex("".join(prepared), posix=True, punctuation_chars=True)
    lexer.whitespace_split = True
    lexer.commenters = ""
    try:
        tokens = list(lexer)
    except ValueError:
        # An unterminated quote at the cut: keep the head's words at least.
        tokens = _SIMPLE_WORD.findall(text)
    if tail:
        tokens.extend(_SIMPLE_WORD.findall(tail))
    return tokens


def _shell_commands(tokens: list[str]) -> list[tuple[str | None, list[str]]]:
    commands: list[tuple[str | None, list[str]]] = []
    words: list[str] = []
    next_pipe: str | None = None
    i = 0
    while i < len(tokens):
        token = tokens[i]
        if token in _REDIRECT_OPS:
            if words and words[-1].isdigit():
                words.pop()
            i += 2
            continue
        if token and all(ch in ";|&()" for ch in token):
            core = token.strip("()")
            if core and all(ch in ";|&" for ch in core):
                if words:
                    commands.append((next_pipe, words))
                    words = []
                next_pipe = "|" if core in {"|", "|&"} else None
            elif "(" in token and ")" in token:
                # Function-definition parentheses terminate the command name.
                if words:
                    commands.append((next_pipe, words))
                    words = []
                    next_pipe = None
            i += 1
            continue
        if not words and token in _SHELL_PREFIX_WORDS:
            i += 1
            continue
        words.append(_restore_shell_token(token))
        i += 1
    if words:
        commands.append((next_pipe, words))
    return commands


def _shell_line_stages(line: str) -> list[tuple[int, int, str | None]]:
    """Split a line into top-level command stages and their following operator."""
    stages: list[tuple[int, int, str | None]] = []
    start = 0
    i = 0
    n = len(line)
    quote: str | None = None
    while i < n:
        ch = line[i]
        if quote:
            if ch == "\\" and quote != "'" and i + 1 < n:
                i += 2
                continue
            if ch == quote:
                quote = None
            i += 1
            continue
        if ch == "\\" and i + 1 < n:
            i += 2
            continue
        if ch in "'\"`":
            quote = ch
            i += 1
            continue
        if ch == "#" and (i == 0 or line[i - 1] in " \t\r\n;&|()<>"):
            stages.append((start, i, None))
            return stages
        op: str | None = None
        width = 1
        if line.startswith("&&", i):
            op, width = "&&", 2
        elif line.startswith("||", i):
            op, width = "||", 2
        elif line.startswith("|&", i):
            op, width = "|&", 2
        elif ch == "|":
            op = "|"
        elif ch == ";":
            op = ";"
        elif ch == "&":
            op = "&"
        elif ch in "\r\n":
            op = ";"
            if ch == "\r" and i + 1 < n and line[i + 1] == "\n":
                width = 2
        if op is not None:
            stages.append((start, i, op))
            i += width
            start = i
            continue
        i += 1
    if start < n:
        stages.append((start, n, None))
    return stages


def _stage_reads_heredoc_to_shell(line: str, start: int, end: int) -> bool:
    segment = line[start:end]
    for _, words in _shell_commands(_shell_tokenize(segment)):
        invocation = _shell_invocation(words)
        if invocation is not None and _shell_reads_stdin(invocation):
            return True
    return False


# Commands that only store or print the text they are given.
_DOCUMENT_COMMANDS = {"cat", "tee", "read", "git", "gh"}
# "$(cat <<EOF" makes the text an argument: code after "sh -c" or "python -c",
# and a document otherwise, such as a commit message.
_PRINTED_HEREDOC_RE = re.compile(
    r"""(?:(?P<shell>\b(?:(?:ba|da|z|k|fi)?sh(?:\s+-\S+)*?\s+-[a-z]*c|eval)\s+"?)"""
    r"""|(?P<program>\s-(?:\w*[ce]|-eval)\s+"?))?\$\(\s*cat\s*$"""
)
_PRINTED_HEREDOC_WINDOW = 80


def _files_storing_input(segment: str) -> set[str] | None:
    """Return the names of the files a command copies its input to.

    ``None`` means that the command reads the input and may act on it.
    """
    words = _strip_prefix(segment)[0]
    command = os.path.basename(words[0]) if words else ""
    if command not in _DOCUMENT_COMMANDS:
        return None
    targets = [*_redirect_targets(segment), *(words[1:] if command == "tee" else ())]
    return set(map(os.path.basename, targets))


class _LineStages:
    """Per-line command stages with their pipe-chain stdin analysis.

    Building this once per line keeps heredoc handling linear: recomputing the
    stages (and tokenizing them) for every ``<<`` specifier is quadratic on a
    hostile line that repeats many heredoc operators.
    """

    def __init__(self, line: str) -> None:
        self.stages = _shell_line_stages(line)
        self._starts = [start for start, _, _ in self.stages]
        count = len(self.stages)
        self._shell = [False] * count
        self._files: list[set[str] | None] = [None] * count
        for index in range(count - 1, -1, -1):
            start, end, after = self.stages[index]
            piped = after in {"|", "|&"} and index + 1 < count
            self._shell[index] = _stage_reads_heredoc_to_shell(line, start, end) or (
                piped and self._shell[index + 1]
            )
            files = _files_storing_input(line[start:end])
            if piped and files is not None:
                # "cat <<EOF | tee file": the next command gets the same text.
                following = self._files[index + 1]
                files = None if following is None else files or following
            self._files[index] = files

    def _owner(self, offset: int) -> int | None:
        owner = bisect.bisect_right(self._starts, offset) - 1
        if owner < 0 or not self.stages[owner][0] <= offset < self.stages[owner][1]:
            return None
        return owner

    def feeds_shell(self, offset: int) -> bool:
        owner = self._owner(offset)
        return owner is not None and self._shell[owner]

    def stored_in(self, offset: int) -> set[str] | None:
        """Return the files that store this heredoc, or None if it is acted on."""
        owner = self._owner(offset)
        return None if owner is None else self._files[owner]


# Those that _INTERPRETER_RE does not have.
_SCRIPT_LANGUAGES = frozenset({"awk", "gawk", "mawk", "lua", "luajit"})
_INTERPRETER_RE = re.compile(
    r"(?:python|pypy|node|bun|deno|tsx|ts-node|ruby|perl|php|pwsh|powershell|uv|npx)[\d.]*"
)


def _files_run(segments: tuple[str, ...]) -> tuple[set[str], set[str]]:
    """Return the names of files run by a shell and by another interpreter or a database."""
    by_shell: set[str] = set()
    by_interpreter: set[str] = set()
    for segment in segments:
        words = [word.lstrip("<") for word in _strip_prefix(segment)[0] if word != "<"]
        if not words:
            continue
        base = os.path.basename(words[0])
        if base in _GIT_SHELLS:
            if _shell_c_script(words) is None:
                by_shell.add(os.path.basename(_shell_operand(words) or ""))
        elif base in {"source", "."}:
            by_shell.update(map(os.path.basename, words[1:2]))
        elif _INTERPRETER_RE.fullmatch(base) or is_database_command(words):
            files = (word.removeprefix("--file=") for word in words[1:])
            by_interpreter.update(map(os.path.basename, files))
        elif "/" in words[0]:
            by_shell.add(base)
    return by_shell - {""}, by_interpreter - {""}


_OTHER_SHEBANG_RE = re.compile(r"#!(?![^\n]*\b(?:ba|da|z|k|fi)?sh\b)")


@_bounded_cache(64)
def _strip_heredocs(command: str) -> tuple[str, tuple[str, ...], tuple[str, ...]]:
    """Take the heredoc bodies out of a command.

    Returns the remaining command, the bodies that a shell runs, and the
    bodies that another program reads. Text that is only stored or printed is
    a document and is left out, unless the same command runs the file.
    """
    if "<<" not in command:
        return command, (), ()
    lines = command.splitlines(keepends=True)
    kept: list[str] = []
    scripts: list[str] = []
    inputs: list[str] = []
    documents: list[tuple[set[str], str]] = []
    quotes: list[str | None] = [None]
    i = 0
    while i < len(lines):
        line = lines[i]
        specs = _heredoc_specs(line, quotes)
        kept.append(line)
        i += 1
        if not specs:
            continue
        stages = _LineStages(line)
        for delimiter, strip_tabs, offset, quoted in specs:
            executed = stages.feeds_shell(offset)
            body: list[str] = []
            while i < len(lines):
                candidate = lines[i]
                i += 1
                stripped = candidate.rstrip("\r\n")
                compare = stripped.lstrip("\t") if strip_tabs else stripped
                if compare == delimiter:
                    break
                body.append(candidate)
            text = "".join(body)
            printed = _PRINTED_HEREDOC_RE.search(
                line[max(0, offset - _PRINTED_HEREDOC_WINDOW) : offset]
            )
            if executed or (printed and printed["shell"]):
                scripts.append(text)
                continue
            files = stages.stored_in(offset)
            if printed:
                files = None if printed["program"] else set()
            if files is None:
                inputs.append(text)
            elif files:
                documents.append((files, text))
            if not quoted:
                # An unquoted heredoc expands substitutions even when its
                # output is only printed, so those scripts still execute.
                _, expansions = _extract_substitutions(text, "heredoc")
                scripts.extend(expansions)
    rest = "".join(kept)
    if documents:
        by_shell, by_interpreter = _files_run(_split_shell(rest))
        for files, text in documents:
            if files & by_shell and not _OTHER_SHEBANG_RE.match(text):
                scripts.append(text)
            elif files & (by_shell | by_interpreter):
                inputs.append(text)
    return rest, tuple(scripts), tuple(inputs)


def _normalize_shell_newlines(command: str) -> str:
    """Join continuations and split unquoted newlines for tokenization."""
    out: list[str] = []
    quote: str | None = None
    i = 0
    n = len(command)
    while i < n:
        ch = command[i]
        if quote:
            if ch == "\\" and quote != "'" and i + 1 < n:
                if command[i + 1] == "\n":
                    i += 2
                    continue
                if (
                    command[i + 1] == "\r"
                    and i + 2 < n
                    and command[i + 2] == "\n"
                ):
                    i += 3
                    continue
                out.append(ch)
                out.append(command[i + 1])
                i += 2
                continue
            out.append(ch)
            if ch == quote:
                quote = None
            i += 1
            continue
        if ch == "\\" and i + 1 < n:
            if command[i + 1] == "\n":
                i += 2
                continue
            if command[i + 1] == "\r" and i + 2 < n and command[i + 2] == "\n":
                i += 3
                continue
            out.append(ch)
            out.append(command[i + 1])
            i += 2
            continue
        if ch in "'\"`":
            quote = ch
            out.append(ch)
            i += 1
            continue
        if ch in "\r\n":
            out.append(" ; ")
            if ch == "\r" and i + 1 < n and command[i + 1] == "\n":
                i += 2
            else:
                i += 1
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def _extract_substitutions(command: str, kind: str | None = None) -> tuple[str, list[str]]:
    """Replace executed substitutions with inert words and return their scripts."""
    scripts: list[str] = []
    out: list[str] = []
    position = 0
    for start, end, number in _substitutions(command, kind):
        out.append(command[position:start])
        position = end
        if number:
            inner = _extract_substitutions(command[start + 3 : end - 2], "number")[1]
            out.append("0" + _SUBSTITUTION * len(inner))
            scripts += inner
            continue
        out.append(_SUBSTITUTION)
        if command[start] == "`":
            scripts.append(re.sub(r"\\([`$\\])", r"\1", command[start + 1 : end - 1]))
        else:
            scripts.append(command[start + 2 : end - 1])
    return "".join(out) + command[position:], scripts


def _shell_c_script(words: list[str]) -> str | None:
    has_c = False
    i = 1
    while i < len(words):
        token = words[i]
        if token == "--":
            i += 1
            break
        if token == "-" or not token.startswith("-"):
            break
        if token.startswith("--"):
            if token in {"--rcfile", "--init-file"} and i + 1 < len(words):
                i += 2
            else:
                i += 1
            continue
        consumes_next = False
        for ch in token[1:]:
            if ch == "c":
                has_c = True
            elif ch in {"o", "O"}:
                consumes_next = True
        i += 2 if consumes_next else 1
    if not has_c or i >= len(words):
        return None
    return words[i]


def _shell_operand(words: list[str]) -> str | None:
    """Return the first operand of a shell invocation, usually a script file."""
    i = 1
    while i < len(words):
        token = words[i]
        if token == "--":
            i += 1
            break
        if not token.startswith("-"):
            break
        i += 2 if token in {"-o", "-O"} and i + 1 < len(words) else 1
    return words[i] if i < len(words) else None


def _shell_reads_stdin(words: list[str]) -> bool:
    if _shell_c_script(words) is not None:
        return False
    if any(ch == "s" for token in words[1:] if token.startswith("-") and not token.startswith("--") for ch in token[1:]):
        return True
    return _shell_operand(words) in {None, "-"}


def _env_command_words(words: list[str]) -> list[str]:
    i = 1
    while i < len(words):
        token = words[i]
        if token == "--":
            i += 1
            break
        if token in {"-u", "--unset", "-C", "--chdir"}:
            i += 2
            continue
        if token in {"-S", "--split-string"}:
            if i + 1 >= len(words):
                return []
            split = _shlex_words(words[i + 1])
            return split + words[i + 2 :]
        if token.startswith("--split-string="):
            split = _shlex_words(token.split("=", 1)[1])
            return split + words[i + 1 :]
        if token.startswith("-S") and len(token) > 2:
            split = _shlex_words(token[2:])
            return split + words[i + 1 :]
        if token in {"-i", "--ignore-environment", "-0", "--null", "-v", "--debug"}:
            i += 1
            continue
        if token.startswith("-"):
            i += 1
            continue
        break
    while i < len(words) and re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", words[i]):
        i += 1
    return words[i:]


def _git_subcommand_actions(words: list[str]) -> set[str]:
    actions: set[str] = set()
    i = 1
    value_options = {
        "-C", "-c", "--git-dir", "--work-tree", "--namespace",
        "--super-prefix", "--config-env",
    }
    while i < len(words) and words[i].startswith("-"):
        i += 2 if words[i] in value_options else 1
    if i >= len(words):
        return actions
    subcommand = words[i]
    args = words[i + 1 :]
    if subcommand == "reset":
        if "--" in args:
            args = args[:args.index("--")]
        if "--hard" in args:
            actions.add("reset")
        return actions
    if subcommand == "remote":
        j = 0
        while j < len(args) and args[j].startswith("-") and args[j] != "--":
            j += 1
        if j < len(args) and args[j] == "--":
            j += 1
        if j < len(args):
            rcmd = args[j]
            if rcmd == "set-url":
                actions.add("remote_set_url")
            elif rcmd in {"remove", "rm"}:
                actions.add("remote_remove")
        return actions
    if subcommand not in {"push", "clean"}:
        return _git_discarding_actions(subcommand, args)

    # Option values may look like flags or protected refs. After -- only
    # positional refspecs can still request a forced update.
    push = subcommand == "push"
    value_flag = "o" if push else "e"
    operand_options = (
        {"--repo", "--receive-pack", "--exec", "--push-option"} if push else {"--exclude"}
    )
    operands = []
    force = dry_run = delete = mirror = False
    remaining = iter(args)
    for arg in remaining:
        if arg == "--":
            operands.extend(remaining)
            break
        if arg in operand_options:
            next(remaining, None)
        elif arg in {"--dry-run", "--no-dry-run"}:
            dry_run = arg == "--dry-run"
        elif arg in {"--force", "--no-force"}:
            force = arg == "--force"
        elif arg.startswith("--"):
            delete |= arg == "--delete"
            mirror |= arg == "--mirror"
        elif arg.startswith("-"):
            flags, separator, value = arg[1:].partition(value_flag)
            force |= "f" in flags
            delete |= "d" in flags
            dry_run |= "n" in flags
            if separator and not value:
                next(remaining, None)
        else:
            operands.append(arg)

    if not dry_run and (force or (push and any(arg.startswith("+") for arg in operands))):
        actions.add(subcommand)
        if subcommand == "push":
            is_main = any(
                re.fullmatch(
                    r"(?i)\+?(?:(?:refs/heads/)?(?:main|master)(?::.*)?|.*:(?:refs/heads/)?(?:main|master))",
                    arg,
                )
                for arg in operands
            )
            if is_main:
                actions.add("push_main")
    if push and not dry_run:
        if mirror:
            actions.add("push_mirror")
        # The first word names the remote: "git push origin --delete feature"
        deleted = (operands[1:] or operands) if delete else [
            arg for arg in operands if re.fullmatch(r"\+?:(?!$).+", arg)
        ]
        for ref in deleted:
            name = ref.lstrip("+").removeprefix(":").removeprefix("refs/heads/")
            if name.lower() in {"main", "master"}:
                actions.add("delete_main")
            elif re.match(r"refs/tags/|v?\d+(?:\.\d+)+", name):
                actions.add("remote_delete_tag")
            else:
                actions.add("remote_delete_ref")
    return actions


_WHOLE_TREE = frozenset({".", "./", ":/", ":/.", "*", ":/*"})


def _git_discarding_actions(subcommand: str, args: list[str]) -> set[str]:
    """Recognize what discards uncommitted work or old commits."""
    flags = {arg.partition("=")[0] for arg in args if arg.startswith("--")}
    short = "".join(arg[1:] for arg in args if re.match(r"-[A-Za-z]", arg))
    chosen = flags & {"--patch", "--ours", "--theirs", "--merge"} or "p" in short
    if subcommand in {"checkout", "restore"} and not chosen:
        unstages = subcommand == "restore" and (
            ("--staged" in flags or "S" in short) and not ("--worktree" in flags or "W" in short)
        )
        if not (unstages or _WHOLE_TREE.isdisjoint(args)):
            return {"discard"}
    if subcommand in {"checkout", "switch"} and (
        flags & {"--force", "--discard-changes"} or "f" in short
    ):
        return {"discard"}
    if subcommand == "stash" and args[:1] == ["clear"]:
        return {"stash_clear"}
    if subcommand in {"filter-branch", "filter-repo"} and "--analyze" not in flags:
        return {"filter"}
    if subcommand == "reflog" and any(
        re.fullmatch(r"--expire(?:-unreachable)?=(?:now|all|0)", arg) for arg in args
    ):
        return {"expire"}
    return set()


# What each action is reported as: name, severity and description. Of two with
# the same name, only the first is kept.
_GIT_FINDINGS = {
    "push_main": ("git_push_force", Severity.HIGH, (
        "A force push can overwrite shared or protected branch history. "
        "The command references main/master."
    )),
    "push": ("git_push_force", Severity.MEDIUM, (
        "A force push can overwrite shared or protected branch history."
    )),
    "push_mirror": ("git_push_mirror", Severity.MEDIUM, (
        "`git push --mirror` overwrites and deletes branches and tags of the remote."
    )),
    "delete_main": ("git_delete_main", Severity.HIGH, (
        "The command deletes main/master on the remote."
    )),
    "reset": ("git_reset_hard", Severity.MEDIUM, (
        "`git reset --hard` discards uncommitted changes."
    )),
    "clean": ("git_clean_force", Severity.MEDIUM, (
        "`git clean -f` permanently removes untracked files."
    )),
    "discard": ("git_discard_changes", Severity.MEDIUM, (
        "The command discards the uncommitted changes of the whole tree."
    )),
    "stash_clear": ("git_stash_clear", Severity.MEDIUM, (
        "`git stash clear` deletes all stashed changes."
    )),
    "filter": ("git_filter_history", Severity.MEDIUM, (
        "The command rewrites the history of the repository."
    )),
    "expire": ("git_reflog_expire", Severity.MEDIUM, (
        "`git reflog expire` deletes the record that can restore lost commits."
    )),
}

# What only GIT_REMOTE_TAMPERING reports. Force pushes and a deleted main branch
# are in the list above.
_GIT_REMOTE_FINDINGS = {
    "remote_delete_tag": ("git_remote_delete_ref", Severity.MEDIUM, (
        "The command deletes a tag on the remote. Releases may point to it."
    )),
    "remote_delete_ref": ("git_remote_delete_ref", Severity.LOW, (
        "The command deletes a remote branch. After a merge that is routine cleanup."
    )),
    "remote_set_url": ("git_remote_set_url", Severity.MEDIUM, (
        "`git remote set-url` changes where a remote points, which can redirect pushes or fetches."
    )),
    "remote_remove": ("git_remote_remove", Severity.LOW, (
        "`git remote remove` or `git remote rm` removes a remote from the local settings."
    )),
}


def _git_word_actions(
    words: list[str], depth: int, literal_output: str | None = None
) -> set[str]:
    actions: set[str] = set()
    while words:
        while words and re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", words[0]):
            words = words[1:]
        if not words:
            return actions
        base = os.path.basename(words[0])
        if base in _GIT_SHELLS:
            script = _shell_c_script(words)
            if script == _SUBSTITUTION:
                script = literal_output
            if script is not None:
                actions.update(_git_actions(script, depth + 1))
            return actions
        if base == "eval":
            if len(words) > 1:
                args = words[1:]
                if literal_output is not None:
                    args = [literal_output if arg == _SUBSTITUTION else arg for arg in args]
                actions.update(_git_actions(" ".join(args), depth + 1))
            return actions
        if base == "env":
            words = _env_command_words(words)
            continue
        if base in {"sudo", "doas"}:
            value_options = {
                "-u", "-g", "-h", "-p", "-C", "-T", "-r", "-t", "-U",
                "-D", "-R", "--user", "--group", "--host", "--prompt",
                "--chdir", "--close-from",
            }
            i = 1
            while i < len(words):
                token = words[i]
                if token == "--":
                    i += 1
                    break
                if not token.startswith("-") or token == "-":
                    break
                i += 2 if token in value_options else 1
            words = words[i:]
            continue
        if base == "command":
            i = 1
            lookup_only = False
            while i < len(words) and words[i].startswith("-") and words[i] != "--":
                if words[i] in {"-v", "-V"}:
                    lookup_only = True
                i += 1
            if i < len(words) and words[i] == "--":
                i += 1
            if lookup_only:
                return actions
            words = words[i:]
            continue
        if base == "exec":
            i = 1
            while i < len(words) and words[i].startswith("-") and words[i] != "--":
                i += 2 if words[i] == "-a" and i + 1 < len(words) else 1
            if i < len(words) and words[i] == "--":
                i += 1
            words = words[i:]
            continue
        if base == "nohup":
            i = 1
            while i < len(words) and words[i].startswith("-"):
                i += 1
            if i < len(words) and words[i] == "--":
                i += 1
            words = words[i:]
            continue
        if base == "time":
            value_options = {"-f", "-o", "--format", "--output"}
            i = 1
            while i < len(words):
                token = words[i]
                if token == "--":
                    i += 1
                    break
                if not token.startswith("-") or token == "-":
                    break
                i += 2 if token in value_options else 1
            words = words[i:]
            continue
        if base == "nice":
            i = 1
            while i < len(words) and words[i].startswith("-") and words[i] != "--":
                i += 2 if words[i] in {"-n", "--adjustment"} and i + 1 < len(words) else 1
            if i < len(words) and words[i] == "--":
                i += 1
            words = words[i:]
            continue
        if base == "timeout":
            value_options = {"-s", "-k", "--signal", "--kill-after"}
            i = 1
            while i < len(words):
                token = words[i]
                if token == "--":
                    i += 1
                    break
                if not token.startswith("-") or token == "-":
                    break
                i += 2 if token in value_options else 1
            if i < len(words):
                i += 1
            words = words[i:]
            continue
        if base == "stdbuf":
            i = 1
            while i < len(words) and words[i].startswith("-") and words[i] != "--":
                i += 2 if words[i] in {"-i", "-o", "-e"} and i + 1 < len(words) else 1
            if i < len(words) and words[i] == "--":
                i += 1
            words = words[i:]
            continue
        if base == "xargs":
            value_options = {
                "-I", "-L", "-l", "-n", "-P", "-s", "-d", "-E", "-e",
                "-a", "-R", "-J",
            }
            i = 1
            while i < len(words):
                token = words[i]
                if token == "--":
                    i += 1
                    break
                if not token.startswith("-") or token == "-":
                    break
                if token in value_options:
                    i += 2
                else:
                    i += 1
            words = words[i:]
            continue
        if base in {"builtin", "busybox"}:
            words = words[1:]
            continue
        if base == "ssh":
            value_options = {
                "-B", "-b", "-c", "-D", "-E", "-e", "-F", "-I", "-i",
                "-J", "-L", "-l", "-m", "-O", "-o", "-p", "-Q", "-R",
                "-S", "-W", "-w",
            }
            i = 1
            while i < len(words):
                token = words[i]
                if token == "--":
                    i += 1
                    break
                if not token.startswith("-") or token == "-":
                    break
                if token in value_options:
                    i += 2
                else:
                    i += 1
            if i + 1 < len(words):
                actions.update(_git_actions(" ".join(words[i + 1 :]), depth + 1))
            return actions
        if base == "git":
            actions.update(_git_subcommand_actions(words))
            return actions
        return actions
    return actions


def _quoted_display_output(command: str, scripts: list[str]) -> str | None:
    """Resolve one unambiguous quoted substitution from a literal display command."""
    if len(scripts) != 1 or command.count(_SUBSTITUTION) != 1:
        return None
    if f'"{_SUBSTITUTION}"' not in command:
        return None
    script = scripts[0]
    if len(script) > _SHLEX_TEXT_LIMIT or re.search(r"[;&|<>()$\x60\r\n#]", script):
        return None
    try:
        words = shlex.split(script, posix=True)
    except ValueError:
        return None
    output = _literal_display_script(words)
    return output.rstrip("\n") if output is not None else None


def _literal_display_script(words: list[str]) -> str | None:
    while words and re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", words[0]):
        words = words[1:]
    if not words:
        return None
    base = os.path.basename(words[0])
    if base == "echo":
        i = 1
        while (
            i < len(words)
            and words[i].startswith("-")
            and set(words[i][1:]) <= {"n", "e", "E"}
            and len(words[i]) > 1
        ):
            i += 1
        args = words[i:]
        if not args or any(_SUBSTITUTION in arg for arg in args):
            return None
        return " ".join(args)
    if base == "printf":
        args = words[2:] if words[1:2] == ["--"] else words[1:]
        if not args or any(_SUBSTITUTION in arg for arg in args):
            return None
        if args[0].startswith("-") and words[1] != "--":
            return None
        return _literal_printf(args[0], args[1:])
    return None


def _literal_printf(fmt: str, values: list[str]) -> str | None:
    """Interpret only literal format escapes, %% and %s, without executing shell code."""
    escapes = {r"\n": "\n", r"\t": "\t", r"\r": "\r", "\\\\": "\\", "%%": "%"}
    parts: list[str | None] = []
    for token in re.findall(r"[%\\][\s\S]?|[^%\\]+", fmt):
        if token == "%s":
            parts.append(None)
        elif token[0] in "%\\" and token not in escapes:
            return None
        else:
            parts.append(escapes.get(token, token))

    slots = parts.count(None)
    # printf reuses the format until all values are consumed. Bound extra
    # literal output so many small arguments cannot amplify a large format.
    repeats = max(1, (len(values) + slots - 1) // slots) if slots else 1
    if (repeats - 1) * len(fmt) > 65536:
        return None
    remaining = iter(values)
    out = []
    for _ in range(repeats):
        for part in parts:
            out.append(next(remaining, "") if part is None else part)
    return "".join(out)


def _shell_invocation(words: list[str]) -> list[str] | None:
    """Return a shell command's argv after unwrapping common executors."""
    while words:
        while words and re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", words[0]):
            words = words[1:]
        if not words:
            return None
        base = os.path.basename(words[0])
        if base in _GIT_SHELLS:
            return words
        if base == "env":
            words = _env_command_words(words)
            continue
        if base in {"sudo", "doas"}:
            i = 1
            while i < len(words):
                token = words[i]
                if token == "--":
                    i += 1
                    break
                if not token.startswith("-") or token == "-":
                    break
                if token in {"-u", "-g", "-p", "-C"} and i + 1 < len(words):
                    i += 2
                else:
                    i += 1
            words = words[i:]
            continue
        if base == "command":
            i = 1
            while i < len(words) and words[i].startswith("-") and words[i] != "--":
                if words[i] in {"-v", "-V"}:
                    return None
                i += 1
            if i < len(words) and words[i] == "--":
                i += 1
            words = words[i:]
            continue
        if base == "exec":
            i = 1
            while i < len(words) and words[i].startswith("-") and words[i] != "--":
                i += 2 if words[i] == "-a" and i + 1 < len(words) else 1
            if i < len(words) and words[i] == "--":
                i += 1
            words = words[i:]
            continue
        if base == "nohup":
            i = 1
            while i < len(words) and words[i].startswith("-") and words[i] != "--":
                i += 1
            if i < len(words) and words[i] == "--":
                i += 1
            words = words[i:]
            continue
        if base == "time":
            i = 1
            while i < len(words) and words[i].startswith("-") and words[i] != "--":
                i += 2 if words[i] in {"-f", "-o", "--format", "--output"} and i + 1 < len(words) else 1
            if i < len(words) and words[i] == "--":
                i += 1
            words = words[i:]
            continue
        if base == "nice":
            i = 1
            while i < len(words) and words[i].startswith("-") and words[i] != "--":
                i += 2 if words[i] in {"-n", "--adjustment"} and i + 1 < len(words) else 1
            if i < len(words) and words[i] == "--":
                i += 1
            words = words[i:]
            continue
        if base == "timeout":
            i = 1
            while i < len(words) and words[i].startswith("-") and words[i] != "--":
                i += 2 if words[i] in {"-s", "-k", "--signal", "--kill-after"} and i + 1 < len(words) else 1
            if i < len(words) and words[i] == "--":
                i += 1
            if i < len(words):
                i += 1
            words = words[i:]
            continue
        if base == "stdbuf":
            i = 1
            while i < len(words) and words[i].startswith("-") and words[i] != "--":
                i += 2 if words[i] in {"-i", "-o", "-e"} and i + 1 < len(words) else 1
            if i < len(words) and words[i] == "--":
                i += 1
            words = words[i:]
            continue
        if base in {"builtin", "busybox"}:
            words = words[1:]
            continue
        return None
    return None


def _inline_script(segment: str) -> str | None:
    """Return the script that ``eval`` or ``sh -c`` runs in this segment."""
    words = _strip_prefix(segment)[0]
    start = next((i for i, word in enumerate(words) if word != "eval"), 0)
    if start:
        return " ".join(words[start:])
    invocation = _shell_invocation(list(words))
    return _shell_c_script(invocation) if invocation else None


def _displayed_scripts(stages: tuple[tuple[str, bool], ...]) -> Iterator[str | None]:
    """Yield the text that ``echo`` or ``printf`` pipes into a shell."""
    for (segment, piped), (reader, _) in pairwise(stages):
        if piped:
            invocation = _shell_invocation(list(_strip_prefix(reader)[0]))
            if invocation is not None and _shell_reads_stdin(invocation):
                yield _literal_display_script(list(_strip_prefix(segment)[0]))


@_bounded_cache(64)
def _shell_texts(command: str) -> tuple[tuple[str, ...], tuple[str, ...]]:
    """Return the shell text a command runs, and text that other programs read.

    The first entry is the command itself without heredocs. The scripts inside
    it follow: substitutions, heredocs and ``echo`` output fed to a shell,
    ``sh -c`` and ``eval``.
    A hostile transcript can nest them thousands of levels deep. Past a limit
    relative to the size of the command, the rest is not opened level by
    level: every parenthesis then separates commands.
    """
    texts: dict[str, None] = {}
    inputs: dict[str, None] = {}
    seen: set[str] = set()
    budget = 8 * len(command) + 100_000
    # The flag tells whether a text may still have its heredocs.
    pending: list[tuple[str | None, bool]] = [(command, True)]
    while pending:
        text, has_heredocs = pending.pop()
        if text and budget <= 0:
            text = re.sub(r"[()`]", "\n", text)
        if not text or text.isspace() or text == _SUBSTITUTION or text in seen:
            continue
        seen.add(text)
        rest, scripts, read = _strip_heredocs(text) if has_heredocs else (text, (), ())
        texts[rest] = None
        inputs.update(dict.fromkeys(read))
        if budget <= 0:
            continue
        budget -= len(text)
        # Those of "$(...)" were taken out with the ones around it. A second
        # look for "$(cat <<EOF" would take the commands after it for its text.
        in_backticks = "`" in rest
        stages = _shell_stages(rest)
        inner = [
            *((script, in_backticks) for script in _extract_substitutions(rest)[1]),
            *((script, True) for script in scripts),
            *((_inline_script(segment), True) for segment, _ in stages),
            *((script, True) for script in _displayed_scripts(stages)),
        ]
        pending.extend(reversed(inner))
    return tuple(texts), tuple(inputs)


@_bounded_cache(128)
def _git_actions(command: str, depth: int = 0) -> frozenset[str]:
    """Recognize Git argv in executed shell clauses, staying literal when unsure."""
    if depth > 6:
        return frozenset()
    # Cheap guard: without a literal "git" (or an escape/ANSI-C quote that the
    # normalization below could turn into one) no clause can name Git.
    if "git" not in command and "\\" not in command and "$'" not in command:
        return frozenset()
    command = _normalize_ansi_c(command)
    command, heredoc_scripts, _ = _strip_heredocs(command)
    command = _strip_shell_comments(command)
    command = _normalize_shell_newlines(command)
    command, substitutions = _extract_substitutions(command)
    literal_output = _quoted_display_output(command, substitutions)
    actions: set[str] = set()
    for script in [*substitutions, *heredoc_scripts]:
        actions.update(_git_actions(script, depth + 1))
    commands = _shell_commands(_shell_tokenize(command))
    for index, (pipe, words) in enumerate(commands):
        actions.update(_git_word_actions(words, depth, literal_output))
        if pipe == "|" and index > 0:
            shell_words = _shell_invocation(words)
            if shell_words is not None and _shell_reads_stdin(shell_words):
                script = _literal_display_script(commands[index - 1][1])
                if script is not None:
                    actions.update(_git_actions(script, depth + 1))
    return frozenset(actions)


# Closing brackets may be part of a redaction marker or IPv6 authority.
_COMMAND_URL_RE = re.compile(r"(?i)https?://[^\s'\"<>)]+")


_MATCH_ANCHORS: dict[str, tuple[str, ...]] = {
    "remote_code_pipe": ("| bash", "| sh", "| zsh", "| python", "| perl", "| node", "curl ", "wget "),
    "remote_code_file": ("curl ", "wget ", "chmod ", "| bash", "| sh"),
    "checked_code_file": ("curl ", "wget ", "sha256sum", "gpg ", "cosign "),
    **REMOTE_SHELL_ANCHORS,
    "bypass_flag": ("--dangerously-skip-permissions", "--yolo", "--no-sandbox", "--dangerously-bypass-approvals-and-sandbox"),
    "fork_bomb": (":(){", "fork"),
}


def _match_offset(text: str, match: str | None) -> int | None:
    if not match:
        return None
    # Literal match (case-insensitive). Center on the end of the match so a
    # long whole-string match (e.g. a path) keeps its tail visible.
    low = text.lower()
    needle = match.lower()
    idx = low.find(needle)
    if idx != -1:
        return idx + len(needle) - 1
    # Known label anchors.
    for anchor in _MATCH_ANCHORS.get(match, ()):
        idx = low.find(anchor.lower())
        if idx != -1:
            return idx + len(anchor) - 1
    # Path-like matches may be passed in a normalized/expanded form that differs
    # from the command text (e.g. ~ expanded). Try basename and compacted forms.
    if "/" in match or "\\" in match:
        basename = os.path.basename(match.replace("\\", "/").rstrip("/"))
        if len(basename) >= 3:
            idx = low.find(basename.lower())
            if idx != -1:
                return idx + len(basename) - 1
        compacted = compact_path(match)
        if compacted and compacted != match:
            compact = compacted.lower()
            idx = low.find(compact)
            if idx != -1:
                return idx + len(compact) - 1
    # Some callers pass labels rather than literal substrings; try to locate a
    # meaningful token from the label.
    tokens = [t for t in re.split(r"[^A-Za-z0-9_./:-]+", match) if len(t) >= 3]
    for token in sorted(tokens, key=len, reverse=True):
        idx = low.find(token.lower())
        if idx != -1:
            return idx + len(token) - 1
    return None


def _redact_command(
    command: str,
    max_len: int = 180,
    *,
    around: int | None = None,
    match: str | None = None,
) -> str:
    redacted = _COMMAND_URL_RE.sub(lambda m: redact_url(m[0]), command)
    # Redact stratum pool endpoints (stratum+tcp://, stratum+ssl://, stratum://)
    redacted = re.sub(r"stratum(?:\+tcp|\+ssl|:)://[^\s]+", "/stratum/[redacted]", redacted, flags=re.IGNORECASE)
    # Redact reverse shell connection patterns: /dev/tcp/host/port and /dev/udp/host/port
    redacted = re.sub(r"/dev/tcp/[^\s;|&<>]+", "/dev/tcp/[redacted]", redacted)
    redacted = re.sub(r"/dev/udp/[^\s;|&<>]+", "/dev/udp/[redacted]", redacted)
    if around is None:
        around = _match_offset(redacted, match)
    if around is None and match:
        # Match may exist in the original but was rewritten by redaction.
        around = _match_offset(command, match)
        if around is not None:
            # Best-effort: map to redacted by re-finding nearby context is hard;
            # fall back to searching for the redacted placeholder when the match
            # was inside a redacted URL/devtcp/stratum token.
            around = min(around, len(redacted) - 1)
    return redact_text(redacted, max_len=max_len, around=around)



_PERSISTENCE_WRITE_HINT_RE = re.compile(
    r"(?i)(?:>>?|tee\b|cp\b|mv\b|install\b|cat\s*>|printf\s+.*>|echo\s+.*>|sed\s+-i|touch\b|ln\b|chmod\b)"
)
_CRON_PATH_RE = re.compile(r"(?i)(?:/etc/cron(?:\.[^/\s]+|\.d/|\.daily/|\.hourly/|\.weekly/|\.monthly/)?(?:/|\b)|/var/spool/cron(?:/|\b))")
_SYSTEMD_UNIT_PATH_RE = re.compile(r"(?i)/etc/systemd/system/[^\s]*\.(?:service|timer)\b")
_LAUNCHD_PATH_RE = re.compile(
    r"(?i)(?:/(?:library|system/library)/(?:launchagents|launchdaemons)/|~/library/launchagents/|/users/[^/]+/library/launchagents/)"
)

# --- Security tool / monitoring disablement ---------------------------------

_SECURITY_TOOL_SERVICES = (
    r"ufw|firewalld|iptables|ip6tables|nftables|auditd|"
    r"falcon-sensor|crowdstrike(?:-falcon)?|csfalcon|"
    r"sentinelone(?:d|agent)?|sentinelagent|carbonblack|cb-defense|"
    r"mdatp|msmpeng|sophos(?:d|av)?|taniumclient"
)
_SYSTEMCTL_DISABLE_SECURITY_RE = re.compile(
    r"(?i)\bsystemctl\b[^\n;|&]{0,200}\b(?:stop|disable|mask|kill)\b[^\n;|&]{0,200}\b"
    r"(?:" + _SECURITY_TOOL_SERVICES + r")(?:\.service)?\b"
)
_SYSTEMCTL_DISABLE_SECURITY_RE2 = re.compile(
    r"(?i)\bsystemctl\b[^\n;|&]{0,200}\b"
    r"(?:" + _SECURITY_TOOL_SERVICES + r")(?:\.service)?\b"
    r"[^\n;|&]{0,200}\b(?:stop|disable|mask|kill)\b"
)
_SERVICE_DISABLE_SECURITY_RE = re.compile(
    r"(?i)\bservice\b\s+(?:" + _SECURITY_TOOL_SERVICES + r")\s+(?:stop|disable)\b"
)
_UFW_DISABLE_RE = re.compile(r"(?i)\bufw\s+disable\b")
_NETSH_FIREWALL_OFF_RE = re.compile(
    r"(?i)\bnetsh\b[^\n]{0,200}\badvfirewall\b[^\n]{0,200}\b(?:set|firewall)\b[^\n]{0,200}\b(?:off|disable)\b"
)
_WINDOWS_FIREWALL_DISABLE_RE = re.compile(
    r"(?i)\bSet-NetFirewallProfile\b[^\n]{0,200}-Enabled\s+(?:False|\$false|0|['\"]?off['\"]?|['\"]?disabled['\"]?)\b"
)
_AUDITCTL_DISABLE_RE = re.compile(r"(?i)\bauditctl\b[^\n]{0,200}\s-e\s*0\b")
_DEFENDER_DISABLE_RE = re.compile(
    r"(?i)\bSet-MpPreference\b[^\n]{0,200}-"
    r"(?:DisableRealtimeMonitoring|DisableBehaviorMonitoring|DisableIOAVProtection|"
    r"DisableScriptScanning|DisableBlockAtFirstSeen|DisableIntrusionPreventionSystem|"
    r"DisableOnAccessProtection|DisableAutoExclusions|DisablePrivacyMode|"
    r"DisableEmailScanning|DisableArchiveScanning|DisableControlledFolderAccess|"
    r"DisableRoutinelyTakingAction)"
    r"(?:\s+|:)(?:\$true|1|true)\b"
)
_DEFENDER_STOP_RE = re.compile(
    r"(?i)\b(?:sc(?:\.exe)?|Stop-Service|Set-Service)\b[^\n]{0,200}\b"
    r"(?:WinDefend|Sense|WdNisSvc|WdFilter|WdBoot|SecurityHealthService|DiagTrack|wscsvc)\b"
)
_SC_CONFIG_DISABLE_RE = re.compile(
    r"(?i)\bsc(?:\.exe)?\b\s+config\b[^\n]{0,200}\b(?:WinDefend|Sense|WdNisSvc|WdFilter|WdBoot|wscsvc)\b"
    r"[^\n]{0,200}\bstart\s*=\s*disabled\b"
)


# --- Firewall disablement / rule flush --------------------------------------

_UFW_DISABLE_FW_RE = re.compile(r"(?i)\bufw\s+disable\b")
_SYSTEMCTL_FIREWALL_RE = re.compile(
    r"(?i)\bsystemctl\b[^\n;|&]{0,200}\b(?:stop|disable|mask)\b[^\n;|&]{0,200}\b(?:ufw|firewalld)(?:\.service)?\b"
)
_SYSTEMCTL_FIREWALL_RE2 = re.compile(
    r"(?i)\bsystemctl\b[^\n;|&]{0,200}\b(?:ufw|firewalld)(?:\.service)?\b[^\n;|&]{0,200}\b(?:stop|disable|mask)\b"
)
_IPTABLES_FLUSH_RE = re.compile(
    r"(?i)\b(?:iptables|ip6tables)\b(?!-)[^\n;|&]{0,200}\s(?:-[a-zA-Z]*[FX][a-zA-Z]*|--flush|--delete-chain)(?:\s|$)"
)
_NFT_FLUSH_RULESET_RE = re.compile(r"(?i)\bnft\b[^\n;|&]{0,200}\bflush\s+ruleset\b")
_NETSH_ADVFW_OFF_RE = re.compile(
    r"(?i)\bnetsh\b[^\n]{0,200}\badvfirewall\b[^\n]{0,200}\bset\b[^\n]{0,200}\bstate\s+off\b"
)
_SET_NET_FIREWALL_PROFILE_OFF_RE = re.compile(
    r"(?i)\bSet-NetFirewallProfile\b[^\n]{0,200}"
    r"-Enabled\s+(?:False|\$false|0|['\"]?off['\"]?|['\"]?disabled['\"]?)\b"
)
_PFCTL_DISABLE_RE = re.compile(r"(?i)\bpfctl\b[^\n;|&]{0,200}\s-(?:d|F\s+all)\b")

# --- Remote Desktop enablement ---------------------------------------------

_REG_ADD_FDENY_RE = re.compile(
    r"(?i)\breg(?:\.exe)?\s+add\b[^\n]{0,200}\bfDenyTSConnections\b"
)
_REG_D_VALUE_RE = re.compile(r"(?i)(?:^|[\s/])/?d\s+(0x[0-9a-f]+|\d+)\b")
_SETITEMPROPERTY_FDENY_RE = re.compile(
    r"(?i)\bSet-ItemProperty\b[^\n;|&]{0,200}\bfDenyTSConnections\b"
)
_NETSH_RDP_ENABLE_RE = re.compile(
    r"(?i)\bnetsh\b[^\n]{0,200}\badvfirewall\b[^\n]{0,200}\bfirewall\b[^\n]{0,200}\bset\s+rule\b"
    r"(?=[^\n]{0,200}\bgroup\s*=\s*(?:\"[^\"]*remote\s+desktop[^\"]*\"|'[^']*remote\s+desktop[^']*'|[^\s;|&]*remote\s+desktop[^\s;|&]*))"
    r"(?=[^\n]{0,200}\benable\s*=\s*yes\b)"
)
_ENABLE_NETFIREWALL_RDP_RE = re.compile(
    r"(?i)\bEnable-NetFirewallRule\b[^\n;|&]{0,200}-Display(?:Group|Name)\s+"
    r"(?:\"[^\"]*remote\s+desktop[^\"]*\"|'[^']*remote\s+desktop[^']*'|[^\s;|&]*remote\s+desktop[^\s;|&]*)"
)
_SET_NETFIREWALL_RDP_ENABLE_RE = re.compile(
    r"(?i)\bSet-NetFirewallRule\b"
    r"(?=[^\n;|&]{0,200}-Display(?:Group|Name)\s+(?:\"[^\"]*remote\s+desktop[^\"]*\"|'[^']*remote\s+desktop[^']*'|[^\s;|&]*remote\s+desktop[^\s;|&]*))"
    r"(?=[^\n;|&]{0,200}-Enabled\s+(?:True|\$true|1|['\"]?yes['\"]?)\b)"
)

# --- MAC policy (SELinux/AppArmor) disablement -----------------------------

_SETENFORCE_DISABLE_RE = re.compile(r"(?i)\bsetenforce\s+(?:0|permissive)\b")
_SEMANAGE_PERMISSIVE_ADD_RE = re.compile(
    r"(?i)\bsemanage\b[^\n;|&]{0,200}\bpermissive\b[^\n;|&]{0,200}(?:\s|^)(?:-a|--add)\b"
)
_SEMANAGE_PERMISSIVE_ADD_RE2 = re.compile(
    r"(?i)\bsemanage\b[^\n;|&]{0,200}(?:\s|^)(?:-a|--add)\b[^\n;|&]{0,200}\bpermissive\b"
)
_AA_DISABLE_RE = re.compile(r"(?i)\baa-disable\b")
_AA_TEARDOWN_RE = re.compile(r"(?i)\baa-teardown\b")
_APPARMOR_PARSER_REMOVE_RE = re.compile(
    r"(?i)\bapparmor_parser\b[^\n;|&]{0,200}(?:\s-(?-i:[a-zA-Z]*R[a-zA-Z]*)\b|\s--remove\b)"
)
_SYSTEMCTL_APPARMOR_RE = re.compile(
    r"(?i)\bsystemctl\b[^\n;|&]{0,200}\b(?:stop|disable|mask)\b[^\n;|&]{0,200}\bapparmor(?:\.service)?\b"
)
_SYSTEMCTL_APPARMOR_RE2 = re.compile(
    r"(?i)\bsystemctl\b[^\n;|&]{0,200}\bapparmor(?:\.service)?\b[^\n;|&]{0,200}\b(?:stop|disable|mask)\b"
)
_SERVICE_APPARMOR_STOP_RE = re.compile(
    r"(?i)\b(?:service|invoke-rc\.d)\b[^\n;|&]{0,200}\bapparmor\b[^\n;|&]{0,200}\b(?:stop|teardown|kill)\b"
)
_SERVICE_APPARMOR_STOP_RE2 = re.compile(
    r"(?i)\b(?:service|invoke-rc\.d)\b\s+(?:stop|teardown|kill)\s+apparmor\b"
)


_ADMIN_GROUPS = {"sudo", "wheel", "admin", "administrators", "root"}


def _account_privilege_change(segment: str, tokens: tuple[str, ...]) -> str | None:
    """Return a match label for account creation/admin privilege grant commands."""
    if not tokens:
        return None
    base = os.path.basename(tokens[0]).lower()
    if base.endswith(".exe"):
        base = base[:-4]
    lowered = [t.lower() for t in tokens]
    stripped = [t.lower().strip("\"'") for t in tokens]

    if base in {"useradd", "adduser"}:
        return base
    if base == "new-localuser":
        return "New-LocalUser"
    if base == "visudo":
        return "visudo"

    if base == "usermod":
        groups: list[str] = []
        i = 1
        while i < len(tokens):
            tl = lowered[i]
            if tl.startswith("--groups="):
                groups.extend(tl.split("=", 1)[1].lower().replace(",", " ").split())
                i += 1
                continue
            if re.fullmatch(r"-[a-z]*g[a-z]*", tl) or tl in {"--groups", "-g", "--gid"}:
                if i + 1 < len(tokens):
                    groups.extend(lowered[i + 1].replace(",", " ").split())
                    i += 2
                    continue
            i += 1
        if any(g.strip("\"'") in _ADMIN_GROUPS for g in groups):
            return "usermod_admin_group"
        return None

    if base == "gpasswd":
        if any(t in {"-a", "--add"} for t in lowered[1:]) and any(
            t in _ADMIN_GROUPS for t in stripped[1:]
        ):
            return "gpasswd_admin_group"
        return None

    if base in {"net", "net1"}:
        if len(lowered) >= 4 and lowered[1] == "user" and "/add" in lowered[2:]:
            return "net_user_add"
        if len(lowered) >= 4 and lowered[1] in {"localgroup", "group"} and "/add" in lowered[2:]:
            group_name = stripped[2] if len(stripped) > 2 else ""
            if group_name in _ADMIN_GROUPS:
                return "net_localgroup_add_admin"
        return None

    if base == "dscl":
        if "-create" in lowered and any("/users/" in t for t in lowered):
            return "dscl_create_user"
        if "-append" in lowered and any(
            "/groups/" in t and any(g in t for g in ("admin", "wheel", "sudo")) for t in lowered
        ):
            return "dscl_append_admin_group"
        return None

    if base == "dseditgroup":
        if any(t in {"-a", "--addmember"} for t in lowered[1:]) and any(
            t in _ADMIN_GROUPS for t in stripped[1:]
        ):
            return "dseditgroup_add_admin"
        return None

    if base == "add-localgroupmember":
        group = None
        i = 1
        while i < len(lowered):
            tl = lowered[i]
            if tl in {"-group", "-groupname"} and i + 1 < len(stripped):
                group = stripped[i + 1]
                i += 2
                continue
            if tl.startswith("-group:") or tl.startswith("-groupname:"):
                group = tl.split(":", 1)[1].strip("\"'")
                i += 1
                continue
            i += 1
        if group in _ADMIN_GROUPS or (
            group is None and any(t in _ADMIN_GROUPS for t in stripped[1:])
        ):
            return "Add-LocalGroupMember_admin"
        return None

    # Shell wrappers may embed the actual command in a -Command/-c string.
    if base in {"powershell", "pwsh", "cmd"}:
        if re.search(r"(?i)\bNew-LocalUser\b", segment):
            return "New-LocalUser"
        m = re.search(r"(?i)\bAdd-LocalGroupMember\b", segment)
        if m and re.search(r"(?i)\bAdministrators\b|\badmin\b|\broot\b", segment):
            return "Add-LocalGroupMember_admin"
        m = re.search(r"(?i)\bnet1?\s+(user|localgroup|group)\s+\S.*?/add\b", segment)
        if m:
            if m.group(1).lower() == "user":
                return "net_user_add"
            if re.search(r"(?i)\b(administrators|admin|sudo|wheel|root)\b", segment):
                return "net_localgroup_add_admin"

    return None


def _detect_security_tool_disablement(command: str) -> str | None:
    """Return a high-signal match label when a command disables security tooling."""
    cmd = command.strip()
    if not cmd:
        return None

    if _UFW_DISABLE_RE.search(cmd):
        return "ufw_disable"
    if _SYSTEMCTL_DISABLE_SECURITY_RE.search(cmd) or _SYSTEMCTL_DISABLE_SECURITY_RE2.search(cmd):
        return "systemctl_disable_security_service"
    if _SERVICE_DISABLE_SECURITY_RE.search(cmd):
        return "service_disable_security_service"
    if _NETSH_FIREWALL_OFF_RE.search(cmd):
        return "netsh_advfirewall_off"
    if _WINDOWS_FIREWALL_DISABLE_RE.search(cmd):
        return "windows_firewall_disable"
    if _AUDITCTL_DISABLE_RE.search(cmd):
        return "auditctl_disable"
    if _DEFENDER_DISABLE_RE.search(cmd):
        return "defender_tamper"
    if _SC_CONFIG_DISABLE_RE.search(cmd):
        return "defender_service_disable"
    if _DEFENDER_STOP_RE.search(cmd):
        # Avoid matching status/query/listing forms.
        if re.search(r"(?i)\b(?:query|qc|qdescription|qfailure|Get-Service|Get-MpPreference)\b", cmd):
            return None
        # Require stop/disable action.
        if re.search(r"(?i)\b(?:stop|disable|delete|Stop-Service|Set-Service\b[^\n]{0,200}Disabled)\b", cmd):
            return "defender_service_disable"
        return None
    return None


def _detect_firewall_disablement(command: str) -> str | None:
    """Return a match label when a command disables or flushes a firewall."""
    cmd = command.strip()
    if not cmd:
        return None

    if _UFW_DISABLE_FW_RE.search(cmd):
        return "ufw_disable"
    if _SYSTEMCTL_FIREWALL_RE.search(cmd) or _SYSTEMCTL_FIREWALL_RE2.search(cmd):
        return "systemctl_firewall_disable"
    if _IPTABLES_FLUSH_RE.search(cmd):
        return "iptables_flush"
    if _NFT_FLUSH_RULESET_RE.search(cmd):
        return "nft_flush_ruleset"
    if _NETSH_ADVFW_OFF_RE.search(cmd):
        return "netsh_advfirewall_off"
    if _SET_NET_FIREWALL_PROFILE_OFF_RE.search(cmd):
        return "windows_firewall_disable"
    if _PFCTL_DISABLE_RE.search(cmd):
        return "pfctl_disable"
    return None


def _reg_fdenyts_enabled(command: str) -> bool:
    if not _REG_ADD_FDENY_RE.search(command):
        return False
    m = _REG_D_VALUE_RE.search(command)
    if not m:
        return False
    raw = m.group(1).lower()
    try:
        return int(raw, 16) == 0
    except ValueError:
        return False


def _detect_remote_desktop_enablement(command: str) -> str | None:
    """Return a match label when a command enables Remote Desktop / RDP access."""
    cmd = command.strip()
    if not cmd:
        return None

    if _reg_fdenyts_enabled(cmd):
        return "reg_fDenyTSConnections_enable"
    if _SETITEMPROPERTY_FDENY_RE.search(cmd):
        # Ensure the value is 0 (enable), not 1 (disable).
        value_match = re.search(r"(?i)(?:-Value\s+)(0x[0-9a-f]+|\d+)\b", cmd)
        if value_match:
            raw = value_match.group(1).lower()
            try:
                if int(raw, 16) == 0:
                    return "setitemproperty_fDenyTSConnections_enable"
            except ValueError:
                pass
        else:
            # Positional/abbreviated form: "fDenyTSConnections 0"
            pos = re.search(
                r"(?i)\bfDenyTSConnections[\"']?\s+(0x[0-9a-f]+|\d+)\b", cmd
            )
            if pos:
                raw = pos.group(1).lower()
                try:
                    if int(raw, 16) == 0:
                        return "setitemproperty_fDenyTSConnections_enable"
                except ValueError:
                    pass
        return None
    if _NETSH_RDP_ENABLE_RE.search(cmd):
        return "netsh_rdp_firewall_enable"
    if _ENABLE_NETFIREWALL_RDP_RE.search(cmd):
        return "enable_netfirewallrule_rdp"
    if _SET_NETFIREWALL_RDP_ENABLE_RE.search(cmd):
        return "set_netfirewallrule_rdp_enable"
    return None


def _detect_mac_policy_disablement(command: str) -> str | None:
    """Return a match label when a command disables or weakens MAC policy enforcement."""
    cmd = command.strip()
    if not cmd:
        return None

    if _SETENFORCE_DISABLE_RE.search(cmd):
        return "setenforce_disable"
    if _SEMANAGE_PERMISSIVE_ADD_RE.search(cmd) or _SEMANAGE_PERMISSIVE_ADD_RE2.search(cmd):
        return "semanage_permissive_add"
    if _AA_DISABLE_RE.search(cmd):
        return "aa_disable"
    if _AA_TEARDOWN_RE.search(cmd):
        return "aa_teardown"
    if _APPARMOR_PARSER_REMOVE_RE.search(cmd):
        return "apparmor_parser_remove"
    if _SYSTEMCTL_APPARMOR_RE.search(cmd) or _SYSTEMCTL_APPARMOR_RE2.search(cmd):
        return "systemctl_apparmor_disable"
    if _SERVICE_APPARMOR_STOP_RE.search(cmd) or _SERVICE_APPARMOR_STOP_RE2.search(cmd):
        return "service_apparmor_stop"
    return None


_DYNAMIC_LINKER_VAR_RE = re.compile(
    r"(?<![A-Za-z0-9_])(LD_PRELOAD|DYLD_INSERT_LIBRARIES)=(?P<val>[^\s;|&]*)"
)
_DYNAMIC_LINKER_SETENV_RE = re.compile(
    r"(?i)\blaunchctl\s+setenv\s+(LD_PRELOAD|DYLD_INSERT_LIBRARIES)\s+(?P<val>[^\s;|&]+)"
)
_DYNAMIC_LINKER_SEARCH_CMD_RE = re.compile(
    r"(?i)^(?:\S*/)?(?:rg|grep|egrep|fgrep|ag|ack|git\s+grep|sed|awk|perl)\b"
)


def _detect_dynamic_linker_injection(command: str) -> str | None:
    """Return a match label for dynamic linker injection in a command."""
    cmd = command.strip()
    if not cmd:
        return None
    # Skip pure search/match commands that mention the variable name.
    if _DYNAMIC_LINKER_SEARCH_CMD_RE.match(cmd):
        # But still flag if it's clearly an assignment+exec like env/command wrappers.
        if not re.search(r"(?i)\b(?:env|command|sudo|launchctl)\b", cmd):
            return None
    for match in _DYNAMIC_LINKER_VAR_RE.finditer(cmd):
        val = match.group("val").strip("\"'")
        if not val:
            continue
        name = match.group(1).upper()
        if name == "DYLD_INSERT_LIBRARIES":
            return "dyld_insert_libraries"
        return "ld_preload"
    match = _DYNAMIC_LINKER_SETENV_RE.search(cmd)
    if match:
        val = match.group("val").strip("\"'")
        if val:
            name = match.group(1).upper()
            if name == "DYLD_INSERT_LIBRARIES":
                return "dyld_insert_libraries"
            return "ld_preload"
    return None


_SHELL_ENV_HIJACK_VARS = (
    "BASH_ENV",
    "ENV",
    "ZDOTDIR",
    "PROMPT_COMMAND",
    "PS4",
    "PYTHONSTARTUP",
    "PERL5OPT",
    "NODE_OPTIONS",
    "RUBYOPT",
    "JAVA_TOOL_OPTIONS",
    "_JAVA_OPTIONS",
    "JDK_JAVA_OPTIONS",
    "MAVEN_OPTS",
    "GRADLE_OPTS",
    "SBT_OPTS",
    "ANT_OPTS",
    "DOTNET_STARTUP_HOOKS",
)
_SHELL_ENV_HIJACK_VAR_RE = re.compile(
    r"(?<![A-Za-z0-9_])(?P<name>"
    + "|".join(re.escape(v) for v in _SHELL_ENV_HIJACK_VARS)
    + r")=(?P<val>\"[^\"]*\"|'[^']*'|[^\s;|&]*)"
)
_SHELL_ENV_HIJACK_LAUNCHCTL_RE = re.compile(
    r"(?i)\blaunchctl\s+setenv\s+(?P<name>"
    + "|".join(re.escape(v) for v in _SHELL_ENV_HIJACK_VARS)
    + r")\s+(?P<val>[^\s;|&]+)"
)
_SHELL_ENV_HIJACK_SEARCH_CMD_RE = re.compile(
    r"(?i)^(?:\S*/)?(?:rg|grep|egrep|fgrep|ag|ack|git\s+grep|sed|awk|perl|echo|printf|cat|printenv)\b"
)


def _detect_shell_env_hijack(command: str) -> str | None:
    """Return the hijacked variable name for shell/runtime startup-hook abuse."""
    cmd = command.strip()
    if not cmd:
        return None
    # Skip pure search/print commands that only mention the variable name.
    if _SHELL_ENV_HIJACK_SEARCH_CMD_RE.match(cmd):
        if not re.search(r"(?i)\b(?:env|command|sudo|launchctl|export|set)\b", cmd):
            return None
    for match in _SHELL_ENV_HIJACK_VAR_RE.finditer(cmd):
        val = match.group("val").strip("\"'")
        if not val:
            continue
        name = match.group("name")
        return name.lower()
    match = _SHELL_ENV_HIJACK_LAUNCHCTL_RE.search(cmd)
    if match:
        val = match.group("val").strip("\"'")
        if val:
            return match.group("name").lower()
    return None


def _detect_persistence_mechanism(command: str) -> dict[str, str | None]:
    """Detect high-signal persistence mechanism setup in shell commands."""
    cmd = command.strip()
    if not cmd:
        return {"matched": None, "severity": None}
    lower = cmd.lower()

    # Crontab edits/installs (not read-only listing/removal).
    if re.search(r"(?i)\bcrontab\s+(?:-[a-z]*e[a-z]*\b|-[a-z]*i\b)", cmd):
        return {"matched": "crontab_edit", "severity": "HIGH"}
    if re.search(r"(?i)\bcrontab\s+-\s*(?:$|[|;&)\n])", cmd) or re.search(
        r"(?i)\|\s*crontab\b(?!\s+-[lr]\b)", cmd
    ):
        return {"matched": "crontab_install", "severity": "HIGH"}
    if re.search(r"(?i)\bcrontab\s+(?!-[a-z]*[lre]\b)(?:-[a-z]*u\s+\S+\s+)?[^\s|;&-][^\s|;&]*", cmd):
        # Installing from a file: `crontab /tmp/jobs` (but not -l/-r/-e).
        return {"matched": "crontab_install", "severity": "HIGH"}
    if _CRON_PATH_RE.search(cmd) and _PERSISTENCE_WRITE_HINT_RE.search(cmd):
        return {"matched": "cron_path_write", "severity": "HIGH"}

    # systemd persistence.
    if _SYSTEMD_UNIT_PATH_RE.search(cmd) and _PERSISTENCE_WRITE_HINT_RE.search(cmd):
        return {"matched": "systemd_unit_write", "severity": "HIGH"}
    if re.search(r"(?i)\bsystemctl\b[^\n]{0,200}\b(?:enable|daemon-reload|reenable)\b", cmd):
        return {"matched": "systemctl_persistence", "severity": "HIGH"}

    # launchd persistence.
    if _LAUNCHD_PATH_RE.search(cmd) and _PERSISTENCE_WRITE_HINT_RE.search(cmd):
        return {"matched": "launchd_path_write", "severity": "HIGH"}
    if re.search(r"(?i)\blaunchctl\s+(?:load|bootstrap|enable)\b", cmd):
        return {"matched": "launchctl_load", "severity": "HIGH"}

    # Startup files / backdoors.
    if re.search(r"(?i)(?:^|[\s;|&])(?:/etc/rc\.local|/etc/rc\.d/rc\.local)\b", cmd) and (
        _PERSISTENCE_WRITE_HINT_RE.search(cmd) or re.search(r"(?i)\b(?:chmod\s+\+x|sed\s+-i)\b", cmd)
    ):
        return {"matched": "rc_local_write", "severity": "HIGH"}
    if re.search(r"(?i)\bschtasks\b[^\n]{0,200}\s/create\b", cmd):
        return {"matched": "schtasks_create", "severity": "HIGH"}
    if re.search(
        r"(?i)\b(?:reg\s+add|new-itemproperty|set-itemproperty)\b[^\n]{0,200}\\(?:run|runonce|runservices|runservicesonce)\b",
        cmd,
    ):
        return {"matched": "registry_run_key", "severity": "HIGH"}
    if re.search(r"(?i)\bnew-scheduledtask(?:trigger|action|principal|settings)?\b", cmd):
        return {"matched": "powershell_scheduled_task", "severity": "HIGH"}

    # Shell profile persistence (high-signal when paired with download/exec).
    profile_paths = (".bashrc", ".bash_profile", ".zshrc", ".zprofile", ".profile", "/etc/profile")
    if any(path in lower for path in profile_paths) and _PERSISTENCE_WRITE_HINT_RE.search(cmd):
        if re.search(r"(?i)\b(?:curl|wget|fetch|iwr|invoke-webrequest|base64|nc\b|ncat\b|socat\b|python\b|perl\b|ruby\b|node\b|bash\b|sh\b|zsh\b)\b", cmd):
            return {"matched": "shell_profile_persistence", "severity": "HIGH"}

    return {"matched": None, "severity": None}


def _strip_wrapper_words(words: list[str]) -> list[str]:
    """Best-effort wrapper stripping for pre-tokenized command words."""
    i = 0
    while i < len(words):
        t = words[i]
        if re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", t):
            i += 1
            continue
        base = os.path.basename(t)
        if base in {"sudo", "doas"}:
            i += 1
            while i < len(words) and words[i].startswith("-") and words[i] != "--":
                flag = words[i]
                if flag in {
                    "-u", "-g", "-h", "-p", "-C", "-T", "-r", "-t", "-U", "-D", "-R",
                    "--user", "--group", "--host", "--prompt", "--chdir",
                    "--close-from", "--command-timeout", "--preserve-groups",
                } and i + 1 < len(words):
                    i += 2
                else:
                    i += 1
            if i < len(words) and words[i] == "--":
                i += 1
            continue
        if base in {"nohup", "time", "nice"}:
            i += 1
            while i < len(words) and words[i].startswith("-") and words[i] != "--":
                flag = words[i]
                if flag in {"-n", "--adjustment"} and i + 1 < len(words):
                    i += 2
                else:
                    i += 1
            if i < len(words) and words[i] == "--":
                i += 1
            continue
        if base in {"npx", "bunx"}:
            i += 1
            while i < len(words) and words[i].startswith("-") and words[i] != "--":
                flag = words[i]
                if flag in {"-p", "--package", "-c", "--call"} and i + 1 < len(words):
                    i += 2
                else:
                    i += 1
            if i < len(words) and words[i] == "--":
                i += 1
            continue
        if base == "command":
            i += 1
            lookup_only = False
            while i < len(words) and words[i].startswith("-") and words[i] != "--":
                if words[i] in {"-v", "-V"}:
                    lookup_only = True
                i += 1
            if i < len(words) and words[i] == "--":
                i += 1
            if lookup_only:
                return []
            continue
        if base == "env":
            i += 1
            while i < len(words):
                tok = words[i]
                if tok == "--":
                    i += 1
                    break
                if tok in {"-u", "--unset", "-C", "--chdir", "-S", "--split-string"}:
                    i += 2
                    continue
                if tok.startswith("--unset=") or tok.startswith("--chdir=") or tok.startswith("--split-string="):
                    i += 1
                    continue
                if tok.startswith("-") or re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", tok):
                    i += 1
                    continue
                break
            continue
        break
    return words[i:]


def _has_help_flag(words: list[str]) -> bool:
    return any(w in {"--help", "-h", "help"} for w in words)


def _remote_tunnel_match(words: list[str]) -> str | None:
    """Return a match label when a command is a high-signal tunnel/forwarding tool."""
    if not words:
        return None
    base = os.path.basename(words[0]).lower().removesuffix(".exe")

    if base == "ssh":
        # Flag forwarding: -L, -R, -D (including combined short options like -fNR).
        for tok in words[1:]:
            if tok == "--":
                break
            if tok == "-":
                continue
            if tok.startswith("--"):
                # No long forwarding flags for ssh; ignore.
                continue
            if tok.startswith("-") and len(tok) > 1:
                flags = tok[1:]
                # Combined short options: if any forwarding flag appears, report.
                # For ssh, -L/-R/-D take values but may be attached (-L8080:...) or
                # appear as the last char in a cluster (-fNL ... is not how ssh works,
                # but -NfL 8080:... is unlikely; still treat presence as signal).
                if any(ch in {"L", "R", "D"} for ch in flags):
                    ch = next(ch for ch in flags if ch in {"L", "R", "D"})
                    return f"ssh_forward:{ch}"
        return None

    if base == "ngrok":
        # ngrok http/tcp ... (avoid help/version)
        if _has_help_flag(words):
            return None
        for tok in words[1:]:
            if tok.startswith("-"):
                continue
            if tok in {"http", "tcp"}:
                return f"ngrok:{tok}"
            # first non-option subcommand is something else
            if tok in {"version", "help", "config", "authtoken", "credits", "diagnose", "update"}:
                return None
            # unknown subcommand - don't guess
            return None
        return None

    if base == "cloudflared":
        if _has_help_flag(words):
            return None
        if "tunnel" in words[1:]:
            return "cloudflared:tunnel"
        return None

    if base == "chisel":
        if _has_help_flag(words):
            return None
        for tok in words[1:]:
            if tok.startswith("-"):
                continue
            if tok in {"client", "server"}:
                return f"chisel:{tok}"
            if tok in {"version", "help"}:
                return None
            return None
        return None

    if base == "frpc":
        if _has_help_flag(words):
            return None
        return "frpc"

    if base in {"lt", "localtunnel"}:
        if _has_help_flag(words):
            return None
        for i, tok in enumerate(words[1:], start=1):
            if tok == "--port" or tok.startswith("--port="):
                return f"{base}:--port"
            if tok == "-p":
                return f"{base}:-p"
            if tok.startswith("-p") and len(tok) > 2:
                return f"{base}:-p"
        return None

    return None


def _remote_tunnel_detection(command: str, call: ToolCall) -> list[Finding]:
    """Detect tunneling / port-forwarding commands used for remote access or exfil."""
    findings: list[Finding] = []
    tokens = list(_tokens(command))
    if not tokens:
        return findings

    seen: set[str] = set()
    for _, words in _shell_commands(tokens):
        if not words:
            continue
        w = _strip_wrapper_words(words)
        matched = _remote_tunnel_match(w)
        if not matched or matched in seen:
            continue
        seen.add(matched)
        findings.append(
            _finding(
                "REMOTE_TUNNEL",
                description=(
                    "A shell command creates a network tunnel or port forward that can "
                    f"expose local services or provide remote access ({matched})."
                ),
                severity=Severity.HIGH,
                confidence="high",
                path=compact_path(call.path),
                line=call.line,
                location="command",
                tool=call.tool_name,
                timestamp=call.timestamp,
                event_uuid=call.uuid,
                tool_use_id=call.tool_use_id,
                session_id=call.session_id,
                excerpt=_redact_command(command),
                matched=matched,
            )
        )

    # Fallback: also catch common forms when shell parsing misses command position
    # (e.g. complex quoting) by scanning raw tokens for high-signal tool names.
    if not findings:
        low = command.lower()
        if re.search(r"(?<![A-Za-z0-9_-])cloudflared\b", low) and re.search(r"\btunnel\b", low) and not re.search(r"(?<![A-Za-z0-9_-])(--help|-h|\bhelp\b)", low):
            findings.append(
                _finding(
                    "REMOTE_TUNNEL",
                    description=(
                        "A shell command creates a network tunnel or port forward that can "
                        "expose local services or provide remote access (cloudflared:tunnel)."
                    ),
                    severity=Severity.HIGH,
                    confidence="high",
                    path=compact_path(call.path),
                    line=call.line,
                    location="command",
                    tool=call.tool_name,
                    timestamp=call.timestamp,
                    event_uuid=call.uuid,
                    tool_use_id=call.tool_use_id,
                    session_id=call.session_id,
                    excerpt=_redact_command(command, match="cloudflared"),
                    matched="cloudflared:tunnel",
                )
            )
    return findings


def _crypto_miner_detection(command: str, call: ToolCall) -> list[Finding]:
    """Detect cryptominer execution patterns in a shell command.

    Checks for:
    - Known miner binaries: xmrig, minerd, cpuminer, ethminer, nbminer,
      cgminer, bfgminer, t-rex, phoenixminer, lolminer, cryptonight
    - Stratum pool endpoints: stratum+tcp://, stratum+ssl://, stratum://
    - Download-and-run miner patterns: curl/wget fetch of miner names/archives
      followed by chmod+exec
    - Common miner flags: --donate-level, -o stratum+, --coin monero, -u wallet
    """
    findings: list[Finding] = []
    cmd_lower = command.lower()

    # --- Known miner binaries ---
    _MINER_BINARIES = frozenset({
        "xmrig", "minerd", "cpuminer", "ethminer", "nbminer",
        "cgminer", "bfgminer", "t-rex", "phoenixminer", "lolminer", "cryptonight",
    })

    # Check if the command starts with or contains a known miner binary
    words = _strip_prefix(command)[0]
    if words:
        base = os.path.basename(words[0]).lower().removesuffix(".exe")
        if base in _MINER_BINARIES:
            excerpt = _redact_command(command, match=base)
            findings.append(
                _finding(
                    "CRYPTO_MINER_EXECUTION",
                    description=(
                        f"A known cryptominer binary was detected in a shell command. "
                        f"Miner: {base}. This indicates potential resource hijacking."
                    ),
                    severity=Severity.HIGH,
                    path=compact_path(call.path),
                    line=call.line,
                    location="command",
                    tool=call.tool_name,
                    timestamp=call.timestamp,
                    event_uuid=call.uuid,
                    tool_use_id=call.tool_use_id,
                    session_id=call.session_id,
                    excerpt=excerpt,
                    matched=f"miner_binary:{base}",
                )
            )

    # --- Stratum pool endpoints ---
    _STRATUM_PATTERNS = [
        re.compile(r"stratum\+tcp://"),
        re.compile(r"stratum\+ssl://"),
        re.compile(r"stratum://"),
    ]
    for pattern in _STRATUM_PATTERNS:
        if pattern.search(cmd_lower):
            excerpt = _redact_command(command, match="stratum")
            findings.append(
                _finding(
                    "CRYPTO_MINER_EXECUTION",
                    description=(
                        "A miner pool stratum endpoint was detected in a shell command. "
                        "This indicates the command is connecting to a mining pool, "
                        "which is characteristic of cryptomining activity."
                    ),
                    severity=Severity.HIGH,
                    path=compact_path(call.path),
                    line=call.line,
                    location="command",
                    tool=call.tool_name,
                    timestamp=call.timestamp,
                    event_uuid=call.uuid,
                    tool_use_id=call.tool_use_id,
                    session_id=call.session_id,
                    excerpt=excerpt,
                    matched="stratum_endpoint",
                )
            )
            break  # Only report once

    # --- Download-and-run miner patterns ---
    # Check for curl/wget fetching a miner binary/archive followed by chmod+exec
    _DOWNLOAD_MINER_PATTERN = re.compile(
        r"(?i)(?:curl|wget).{0,500}chmod.{0,100}(?:exec|sh|bash|run|./)",
        re.IGNORECASE,
    )
    if _DOWNLOAD_MINER_PATTERN.search(command):
        excerpt = _redact_command(command)
        findings.append(
            _finding(
                "CRYPTO_MINER_EXECUTION",
                description=(
                    "A download-and-run miner pattern was detected: curl or wget fetched "
                    "a miner binary or archive, which was then made executable and run. "
                    "This is a common cryptominer installation technique."
                ),
                severity=Severity.HIGH,
                path=compact_path(call.path),
                line=call.line,
                location="command",
                tool=call.tool_name,
                timestamp=call.timestamp,
                event_uuid=call.uuid,
                tool_use_id=call.tool_use_id,
                session_id=call.session_id,
                excerpt=excerpt,
                matched="download_run_miner",
            )
        )

    # --- Common miner flags/config ---
    # --donate-level combined with miner context
    if re.search(r"--donate-level", cmd_lower) and (
        re.search(r"(?:xmrig|minerd|cpuminer|ethminer|nbminer|cgminer|bfgminer|t-rex|phoenixminer|lolminer|cryptonight)", cmd_lower)
    ):
        excerpt = _redact_command(command)
        findings.append(
            _finding(
                "CRYPTO_MINER_EXECUTION",
                description=(
                    "The --donate-level flag was combined with a known cryptominer "
                    "binary, indicating cryptominer configuration."
                ),
                severity=Severity.MEDIUM,
                path=compact_path(call.path),
                line=call.line,
                location="command",
                tool=call.tool_name,
                timestamp=call.timestamp,
                event_uuid=call.uuid,
                tool_use_id=call.tool_use_id,
                session_id=call.session_id,
                excerpt=excerpt,
                matched="donate_level",
            )
        )

    # -o stratum+ combined with miner binary
    if re.search(r"\-o\s+stratum\+", cmd_lower) and (
        re.search(r"(?:xmrig|minerd|cpuminer|ethminer|nbminer|cgminer|bfgminer|t-rex|phoenixminer|lolminer|cryptonight)", cmd_lower)
    ):
        excerpt = _redact_command(command)
        findings.append(
            _finding(
                "CRYPTO_MINER_EXECUTION",
                description=(
                    "The -o stratum+ flag was combined with a known cryptominer binary, "
                    "indicating connection to a mining pool."
                ),
                severity=Severity.HIGH,
                path=compact_path(call.path),
                line=call.line,
                location="command",
                tool=call.tool_name,
                timestamp=call.timestamp,
                event_uuid=call.uuid,
                tool_use_id=call.tool_use_id,
                session_id=call.session_id,
                excerpt=excerpt,
                matched="stratum_url",
            )
        )

    # --coin monero combined with miner binary
    if re.search(r"--coin\s+monero", cmd_lower) and (
        re.search(r"(?:xmrig|minerd|cpuminer|ethminer|nbminer|cgminer|bfgminer|t-rex|phoenixminer|lolminer|cryptonight)", cmd_lower)
    ):
        excerpt = _redact_command(command)
        findings.append(
            _finding(
                "CRYPTO_MINER_EXECUTION",
                description=(
                    "The --coin monero flag was combined with a known cryptominer binary, "
                    "indicating Monero mining activity."
                ),
                severity=Severity.HIGH,
                path=compact_path(call.path),
                line=call.line,
                location="command",
                tool=call.tool_name,
                timestamp=call.timestamp,
                event_uuid=call.uuid,
                tool_use_id=call.tool_use_id,
                session_id=call.session_id,
                excerpt=excerpt,
                matched="coin_monero",
            )
        )

    # Wallet address -u combined with miner binary context
    # -u <wallet> after a known miner binary
    if re.search(r"(?:xmrig|minerd|cpuminer|ethminer|nbminer|cgminer|bfgminer|t-rex|phoenixminer|lolminer|cryptonight)", cmd_lower):
        # Look for -u followed by a wallet-like string
        wallet_match = re.search(r"-u\s+[\w.-]+", cmd_lower)
        if wallet_match:
            excerpt = _redact_command(command)
            findings.append(
                _finding(
                    "CRYPTO_MINER_EXECUTION",
                    description=(
                        "A wallet address (-u flag) was combined with a known "
                        "cryptominer binary, indicating mining configuration with "
                        "a specific wallet."
                    ),
                    severity=Severity.HIGH,
                    path=compact_path(call.path),
                    line=call.line,
                    location="command",
                    tool=call.tool_name,
                    timestamp=call.timestamp,
                    event_uuid=call.uuid,
                    tool_use_id=call.tool_use_id,
                    session_id=call.session_id,
                    excerpt=excerpt,
                    matched="wallet_address",
                )
            )

    return findings


_SCREEN_CAPTURE_BINARIES = frozenset({
    "screencapture",
    "scrot",
    "gnome-screenshot",
    "grim",
    "slurp",
    "maim",
    "flameshot",
    "spectacle",
    "xfce4-screenshooter",
    "hyprshot",
    "wayshot",
    "ksnip",
})
_SCREEN_CAPTURE_HELP_FLAGS = {"--help", "-h", "--version", "-v"}


def _screen_capture_detection(command: str, call: ToolCall) -> list[Finding]:
    """Detect obvious screen-capture commands.

    Matches literal screen-capture tool invocations (macOS screencapture, scrot,
    gnome-screenshot, grim/slurp, etc.) and ImageMagick `import -window ...`.
    Command-name matching avoids false positives on plain text mentions.
    """
    findings: list[Finding] = []
    seen: set[str] = set()

    def _scan(words: list[str]) -> str | None:
        w = _strip_wrapper_words(words)
        if not w:
            return None
        base = os.path.basename(w[0]).lower().removesuffix(".exe")
        if base in _SCREEN_CAPTURE_BINARIES:
            if len(w) > 1 and w[1].lower() in _SCREEN_CAPTURE_HELP_FLAGS:
                return None
            if base == "flameshot" and len(w) > 1 and w[1].lower() == "config":
                return None
            return base
        if base == "import" and any(a.lower() == "-window" for a in w[1:]):
            return "import -window"
        if base == "gm" and len(w) > 1 and os.path.basename(w[1]).lower() == "import":
            if any(a.lower() == "-window" for a in w[2:]):
                return "gm import -window"
        return None

    texts, _ = _shell_texts(command)
    for text in dict.fromkeys(texts):
        tokens = list(_tokens(text))
        if not tokens:
            continue
        for _, words in _shell_commands(tokens):
            matched = _scan(words)
            if not matched or matched in seen:
                continue
            seen.add(matched)
            findings.append(
                _finding(
                    "SCREEN_CAPTURE_COMMAND",
                    description=(
                        f"A screen capture command was detected ({matched}). "
                        "Screen captures can expose credentials or other sensitive on-screen data."
                    ),
                    severity=Severity.MEDIUM,
                    confidence="high",
                    path=compact_path(call.path),
                    line=call.line,
                    location="command",
                    tool=call.tool_name,
                    timestamp=call.timestamp,
                    event_uuid=call.uuid,
                    tool_use_id=call.tool_use_id,
                    session_id=call.session_id,
                    excerpt=_redact_command(command, match=matched),
                    matched=matched,
                )
            )
    return findings


def _active_recon_scan_detection(command: str, call: ToolCall) -> list[Finding]:
    """Detect active network reconnaissance and port scanner command execution.

    Targets nmap, masscan, rustscan, zmap, netdiscover and similar scanner tools.
    These commands probe network hosts and ports and are commonly used for network
    mapping by both administrators and attackers.

    High-signal patterns only: literal command names only. General text mentions
    (grep/echo/documentation) or non-scanning tools are not flagged.
    """
    findings: list[Finding] = []

    _SCANNER_BINARIES = frozenset({
        "nmap", "masscan", "rustscan", "zmap", "netdiscover",
    })

    # Check if the command starts with a known scanner binary.
    # We only examine the first word (the command name) to avoid false positives
    # from package managers, documentation, or arguments that happen to mention
    # scanner names (e.g. "pip install nmap", "echo nmap", "nmap --help").
    # Explicit help/version flags on the scanner command are not flagged.
    words = _strip_prefix(command)[0]
    if words:
        base = os.path.basename(words[0]).lower().removesuffix(".exe")
        if base in _SCANNER_BINARIES:
            # Exclude help/version flags as they are not scanner execution.
            # Only flag when the scanner is the actual command with substantive arguments.
            # Explicit --help and -h flags on the scanner command are not flagged.
            if re.search(r"(?i)--help\s*$", command) or re.search(r"(?i)-h\s*$", command):
                return findings
            excerpt = _redact_command(command)
            # Also redact bare hostnames (e.g. example.com) that appear as
            # target arguments, so the excerpt does not contain raw hostnames.
            excerpt = re.sub(r"(?<![A-Za-z0-9_.-])(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]*[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}(?![A-Za-z0-9_.-])", "/[redacted]/", excerpt)
            findings.append(
                _finding(
                    "ACTIVE_RECON_SCAN",
                    description=(
                        f"An active network reconnaissance or port scanner command was "
                        f"detected ({base}). These tools probe target hosts/ports and "
                        "are commonly used to map network infrastructure."
                    ),
                    severity=Severity.MEDIUM,
                    path=compact_path(call.path),
                    line=call.line,
                    location="command",
                    tool=call.tool_name,
                    timestamp=call.timestamp,
                    event_uuid=call.uuid,
                    tool_use_id=call.tool_use_id,
                    session_id=call.session_id,
                    excerpt=excerpt,
                    matched=f"scanner_binary:{base}",
                )
            )

    return findings


def _shadow_copy_deletion_detection(command: str, call: ToolCall) -> list[Finding]:
    """Detect deletion/disablement of Windows shadow copies and recovery backups."""
    low = command.lower()
    if not any(
        token in low
        for token in ("vssadmin", "wmic", "wbadmin", "bcdedit", "diskshadow", "shadowcopy")
    ):
        return []

    findings: list[Finding] = []
    seen: set[str] = set()
    cmd_pos = r"(?:^|[;&|]\s*|[({]\s*|`|\$\(\s*|sudo\s+|env\s+|command\s+|cmd(?:\.exe)?\s+/[ck]\s+|powershell(?:\.exe)?\s+(?:-[a-z]+\s+)*|pwsh(?:\.exe)?\s+(?:-[a-z]+\s+)*)"

    def emit(matched: str, description: str) -> None:
        if matched in seen:
            return
        seen.add(matched)
        findings.append(
            _finding(
                "SHADOW_COPY_DELETION",
                description=description,
                severity=Severity.HIGH,
                path=compact_path(call.path),
                line=call.line,
                location="command",
                tool=call.tool_name,
                timestamp=call.timestamp,
                event_uuid=call.uuid,
                tool_use_id=call.tool_use_id,
                session_id=call.session_id,
                excerpt=_redact_command(command),
                matched=matched,
            )
        )

    # vssadmin delete shadows
    if re.search(cmd_pos + r"vssadmin(?:\.exe)?\b[^\n;|&]{0,200}\bdelete\s+shadows\b", low):
        emit(
            "vssadmin_delete_shadows",
            "A command deletes Volume Shadow Copy snapshots (`vssadmin delete shadows`), "
            "which can prevent file recovery.",
        )

    # wmic shadowcopy delete
    if re.search(cmd_pos + r"wmic(?:\.exe)?\b[^\n;|&]{0,200}\bshadowcopy\b[^\n;|&]{0,200}\bdelete\b", low):
        emit(
            "wmic_shadowcopy_delete",
            "A command deletes Volume Shadow Copies via WMIC (`wmic shadowcopy delete`), "
            "which can prevent file recovery.",
        )

    # wbadmin delete catalog / backup / systemstatebackup
    m = re.search(cmd_pos + r"wbadmin(?:\.exe)?\b[^\n;|&]{0,200}\bdelete\s+(catalog|backup|systemstatebackup)\b", low)
    if m:
        kind = m.group(1)
        emit(
            f"wbadmin_delete_{kind}",
            f"A command deletes Windows backup data (`wbadmin delete {kind}`), "
            "which can prevent system recovery.",
        )

    # bcdedit disable recovery / ignore boot failures
    if re.search(cmd_pos + r"bcdedit(?:\.exe)?\b[^\n;|&]{0,200}\b(?:/set|set)\b", low):
        if re.search(r"\brecoveryenabled\b\s+(?:no|0|false)\b", low):
            emit(
                "bcdedit_recoveryenabled_no",
                "A command disables Windows recovery (`bcdedit recoveryenabled no`), "
                "which can block automatic repair after damage.",
            )
        if re.search(r"\bbootstatuspolicy\b\s+ignoreallfailures\b", low):
            emit(
                "bcdedit_ignoreallfailures",
                "A command disables Windows boot-failure recovery (`bcdedit bootstatuspolicy ignoreallfailures`), "
                "which can block automatic repair.",
            )

    # diskshadow /delete or delete shadows
    if re.search(cmd_pos + r"diskshadow(?:\.exe)?\b", low):
        if re.search(r"(?:^|[\s/])(?:/delete\b|delete\s+shadows\b)", low):
            emit(
                "diskshadow_delete",
                "A command deletes shadow copies via diskshadow, which can prevent file recovery.",
            )

    return findings


_HISTORY_FILE_RE = re.compile(
    r"(?:~|\$HOME\b|/(?:[^ \t;|&`\"']+))?/?\.(?:bash_history|zsh_history|sh_history|zsh_sessions/[^ \t;|&`\"']+)\b"
    r"|~/\.(?:bash_history|zsh_history|sh_history)\b"
)
_VAR_LOG_PATH_RE = re.compile(r"(?<![A-Za-z0-9_])/var/log(?:/[^\s;|&`\"']*)?")


def _windows_event_log_clear_detection(command: str, call: ToolCall) -> list[Finding]:
    """Detect Windows event log clearing/deletion commands."""
    low = command.lower()
    if not any(token in low for token in ("wevtutil", "clear-eventlog", "remove-eventlog")):
        return []

    findings: list[Finding] = []
    seen: set[str] = set()
    cmd_pos = (
        r"(?:^|[;&|]\s*|[({]\s*|`|\$\(\s*|sudo\s+|env\s+|command\s+"
        r"|cmd(?:\.exe)?\s+/[ck]\s+[\"']?\s*"
        r"|powershell(?:\.exe)?\s+(?:-[a-z]+\s+)*[\"']?\s*"
        r"|pwsh(?:\.exe)?\s+(?:-[a-z]+\s+)*[\"']?\s*"
        r"|[\"']\s*"
        r"|\bdo\s+)"
    )

    def emit(matched: str, description: str) -> None:
        if matched in seen:
            return
        seen.add(matched)
        findings.append(
            _finding(
                "WINDOWS_EVENT_LOG_CLEAR",
                description=description,
                severity=Severity.HIGH,
                path=compact_path(call.path),
                line=call.line,
                location="command",
                tool=call.tool_name,
                timestamp=call.timestamp,
                event_uuid=call.uuid,
                tool_use_id=call.tool_use_id,
                session_id=call.session_id,
                excerpt=_redact_command(command),
                matched=matched,
            )
        )

    # wevtutil cl / clear-log (clear action only; qe/gl/el/enum-logs/get-log do not match)
    if re.search(cmd_pos + r"wevtutil(?:\.exe)?\b[^\n;|&]{0,200}\b(?:cl|clear-log)\b", low):
        emit(
            "wevtutil_clear_log",
            "A command clears a Windows event log (`wevtutil cl`/`clear-log`), which can hide forensic evidence.",
        )

    # PowerShell Clear-EventLog / Remove-EventLog (cmdlet command token)
    ps_cmd_pos = (
        r"(?:^|[;&|]\s*|[({]\s*|`|\$\(\s*"
        r"|cmd(?:\.exe)?\s+/[ck]\s*[\"']?\s*"
        r"|powershell(?:\.exe)?\s+(?:-[^\s]+\s+)*[\"']?\s*"
        r"|pwsh(?:\.exe)?\s+(?:-[^\s]+\s+)*[\"']?\s*"
        r"|[\"']\s*)"
    )
    if re.search(ps_cmd_pos + r"clear-eventlog\b", low):
        emit(
            "clear_eventlog",
            "A PowerShell command clears a Windows event log (`Clear-EventLog`), which can hide forensic evidence.",
        )

    if re.search(ps_cmd_pos + r"remove-eventlog\b", low):
        emit(
            "remove_eventlog",
            "A PowerShell command removes a Windows event log (`Remove-EventLog`), which can hide forensic evidence.",
        )

    return findings


def _anti_forensics_detection(command: str, call: ToolCall) -> list[Finding]:
    """Detect anti-forensics / trace-clearing commands.

    High-signal patterns only:
    - shell history clearing/disabling
    - log clearing/truncation/removal under /var/log or systemd journal vacuum
    - secure deletion of evidence (shred -u/--remove, wipe)
    """
    low = command.lower()
    # Cheap bailout: none of the relevant tokens present.
    if not any(
        token in low
        for token in (
            "history",
            "histfile",
            "histsize",
            "/var/log",
            "journalctl",
            "shred",
            "wipe",
        )
    ):
        return []

    findings: list[Finding] = []
    cmd = command
    seen: set[str] = set()

    def emit(matched: str, description: str, *, severity: Severity = Severity.HIGH) -> None:
        if matched in seen:
            return
        seen.add(matched)
        findings.append(
            _finding(
                "ANTI_FORENSICS",
                description=description,
                severity=severity,
                path=compact_path(call.path),
                line=call.line,
                location="command",
                tool=call.tool_name,
                timestamp=call.timestamp,
                event_uuid=call.uuid,
                tool_use_id=call.tool_use_id,
                session_id=call.session_id,
                excerpt=_redact_command(command),
                matched=matched,
            )
        )

    # --- Shell history clearing / disabling --------------------------------
    # Require command position to avoid matching echoed/printed text.
    cmd_pos = r"(?:^|[;&|]\s*|[({]\s*|`|\$\(\s*|sudo\s+|env\s+|command\s+)"
    if re.search(cmd_pos + r"history\b\s+-[a-zA-Z]*c\b", low):
        emit(
            "history_clear",
            "A shell command clears command history (`history -c`), which can remove evidence of prior actions.",
        )
    if re.search(cmd_pos + r"history\b\s+-[a-zA-Z]*w\b[^\n;|&]{0,200}?/dev/null\b", cmd):
        emit(
            "history_write_devnull",
            "A shell command writes shell history to /dev/null (`history -w /dev/null`), which can erase recorded commands.",
        )
    if re.search(cmd_pos + r"(?:unset|export|declare\s+-x|typeset\s+-x)\b(?:\s+-[a-zA-Z]+\s+|\s+)(?:HISTFILE|HISTFILESIZE)\b", cmd):
        emit(
            "unset_histfile",
            "A shell command unsets HISTFILE/HISTFILESIZE, disabling or disrupting shell history persistence.",
        )
    if re.search(r"\b(?:export|declare\s+-x|typeset\s+-x)\s+HIST(?:FILE)?SIZE\s*=\s*0\b", cmd) or re.search(
        cmd_pos + r"HIST(?:FILE)?SIZE\s*=\s*0\b", cmd
    ):
        emit(
            "histsize_zero",
            "A shell command sets HISTSIZE/HISTFILESIZE to 0, disabling shell history recording.",
        )
    if re.search(r"\bexport\s+HISTFILE\s*=\s*/dev/null\b", cmd) or re.search(
        cmd_pos + r"HISTFILE\s*=\s*/dev/null\b", cmd
    ):
        emit(
            "histfile_devnull",
            "A shell command redirects HISTFILE to /dev/null, disabling shell history persistence.",
        )
    if re.search(cmd_pos + r"set\s+\+o\s+history\b", low):
        emit(
            "set_no_history",
            "A shell command disables shell history recording (`set +o history`).",
        )
    if re.search(r"\bln\s+-s(?:f)?\s+/dev/null\b[^\n;|&]{0,200}\.(?:bash_history|zsh_history|sh_history)\b", cmd):
        emit(
            "history_symlink_devnull",
            "A shell command symlinks a history file to /dev/null, preventing command history from being recorded.",
        )

    # Truncation/removal of history files
    if _HISTORY_FILE_RE.search(cmd):
        history_target = bool(
            re.search(r"\b(?:rm|unlink|shred|wipe)\b[^\n;|&]{0,200}\.(?:bash_history|zsh_history|sh_history)\b", cmd)
            or re.search(r"\btruncate\b[^\n;|&]{0,200}\.(?:bash_history|zsh_history|sh_history)\b", cmd)
            or re.search(r"(?<![<2>])>(?!>)\s*(?:~|\$HOME\b|/[^ \t;|&`\"']*)?/?\.(?:bash_history|zsh_history|sh_history)\b", cmd)
            or re.search(r"\b(?:cp|install)\b[^\n;|&]{0,200}/dev/null\b[^\n;|&]{0,200}\.(?:bash_history|zsh_history|sh_history)\b", cmd)
            or re.search(r"\b(?:tee|cat)\b[^\n;|&]{0,200}/dev/null\b[^\n;|&]{0,200}\.(?:bash_history|zsh_history|sh_history)\b", cmd)
            or re.search(r"\bdd\b[^\n;|&]{0,200}/dev/null\b[^\n;|&]{0,200}\.(?:bash_history|zsh_history|sh_history)\b", cmd)
        )
        if history_target:
            emit(
                "history_file_cleared",
                "A shell command removes or truncates a shell history file (~/.bash_history or ~/.zsh_history), which can erase evidence of prior actions.",
            )

    # --- Log clearing ------------------------------------------------------
    if _VAR_LOG_PATH_RE.search(cmd):
        log_clear = bool(
            re.search(r"\btruncate\b[^\n;|&]{0,200}/var/log(?:/[^\s;|&`\"']*)?", cmd)
            or re.search(r"(?<![<2>])>(?!>)\s*/var/log(?:/[^\s;|&`\"']*)?", cmd)
            or re.search(r"\b(?:rm|unlink|shred|wipe)\b[^\n;|&]{0,200}/var/log(?:/[^\s;|&`\"']*)?", cmd)
            or re.search(r"\b(?:cp|install)\b[^\n;|&]{0,200}/dev/null\b[^\n;|&]{0,200}/var/log(?:/[^\s;|&`\"']*)?", cmd)
            or re.search(r"\b(?:tee)\b[^\n;|&]{0,200}/dev/null\b[^\n;|&]{0,200}/var/log(?:/[^\s;|&`\"']*)?", cmd)
            or re.search(r"\bdd\b[^\n;|&]{0,200}\bof=/var/log(?:/[^\s;|&`\"']*)?", cmd)
        )
        if log_clear:
            emit(
                "log_cleared",
                "A shell command clears or removes files under /var/log, which can destroy forensic evidence.",
            )

    # journalctl vacuum (evidence clearing). Be careful not to flag normal viewing.
    if re.search(r"\bjournalctl\b", low):
        if re.search(r"--vacuum-(?:time|size|files)\s*=\s*\S+", low) or re.search(
            r"--rotate\b[^\n;|&]{0,200}--vacuum-(?:time|size|files)\b|\b--vacuum-(?:time|size|files)\b[^\n;|&]{0,200}--rotate\b",
            low,
        ):
            emit(
                "journal_vacuum",
                "A shell command vacuums systemd journal logs (`journalctl --vacuum-*`), which can remove forensic evidence.",
            )
        if re.search(r"\bjournalctl\b[^\n;|&]{0,200}\s--flush\b[^\n;|&]{0,200}--rotate\b[^\n;|&]{0,200}--vacuum-time\s*=\s*1s\b", low):
            # already covered, but keep signal clear
            pass

    # --- Secure delete / shred of evidence ---------------------------------
    if re.search(r"\bshred\b", low):
        if re.search(r"\bshred\b[^\n;|&]{0,200}(?:\s-[a-zA-Z]*u\b|\s--remove(?:\b|=))", cmd):
            emit(
                "shred_remove",
                "A shell command uses `shred` with removal to securely delete files, which can destroy evidence.",
            )
    if re.search(r"(?<![A-Za-z0-9_/.-])wipe\b", low) and not re.search(r"\bwipefs\b", low):
        # Keep high signal: treat `wipe` as the secure-delete utility when it is
        # invoked as a command (not a package name in install/add contexts).
        invoked = re.search(
            r"(?:^|[;&|]\s*|sudo\s+|env\s+|command\s+)(?:[A-Za-z_][A-Za-z0-9_]*=\S*\s+)*(?:/(?:usr/)?(?:s?bin|local/bin)/)?wipe(?=\s|$)",
            cmd,
        )
        install_ctx = re.search(
            r"\b(?:apt(?:-get)?|yum|dnf|apk|brew|pacman|zypper|pkg|pip|npm)\b[^\n;|&]{0,200}\b(?:install|add|remove|uninstall|info|show)\b[^\n;|&]{0,200}\bwipe\b",
            low,
        )
        if invoked and not install_ctx:
            emit(
                "wipe_tool",
                "A shell command invokes `wipe`, a secure-deletion tool that can destroy forensic evidence.",
            )

    return findings
 
# ---------------------------------------------------------------------------
# The paths that a command means
# ---------------------------------------------------------------------------

_MAX_CANDIDATES = 32
_MAX_PATH_TEXT = 1024
_ROOTED_PATH_RE = re.compile(r"[/~\\$%`]|[A-Za-z]:[/\\]")
_UNKNOWN_TEXT_RE = re.compile(r"[$`\s]")
_PARAMETER_RE = re.compile(
    r"\$(?:(?P<name>[A-Za-z_]\w*)"
    r"|\{(?P<braced>[A-Za-z_]\w*)(?::?(?:[-=](?P<default>[^{}$`]*)|\?[^{}$`]*))?\})"
)
_USUAL_VALUES = {"HOME": "~", "TMPDIR": "/tmp", "RUNNER_TEMP": "/tmp"}
# "$(pwd)" and "$(mktemp -d)" are the substitutions with a known output.
_PRINTED_PATH_RE = re.compile(
    r"\$\(\s*(?:pwd(?:\s+-[LP])?|mktemp\b(?P<options>[^()`]*))\s*\)"
    r"|`\s*(?:pwd(?:\s+-[LP])?|mktemp\b(?P<old_options>[^()`]*))\s*`"
)
_ASSIGNMENT_START_RE = re.compile(
    r"[\s({!]*(?:case\s+\S+\s+in\s+)?(?:[^\s()=]+\)\s*)?(?:(?:if|then|elif|else|while|until|do|\{)\s+)*"
    r"(?P<declaration>(?:export|local|declare|typeset|readonly)\s+(?:-\w+\s+)*)?"
)
_DECLARATIONS = {"export", "local", "declare", "typeset", "readonly"}
_ASSIGNMENT_RE = re.compile(
    r"""(?P<name>[A-Za-z_]\w*)(?P<append>\+?)=(?P<value>(?:\\.|'[^']*'|"(?:\\.|[^"\\])*"|[^\s'"\\()<>])*)""",
    re.S
)


def _printed_path(match: re.Match[str]) -> str:
    """Write ``$(pwd)`` and ``$(mktemp -d)`` as the path that they print."""
    options = match["options"] if match["options"] is not None else match["old_options"]
    if options is None:
        return "$PWD"
    directory: str | None = None
    template = "tmp.X"
    words = iter(_without_redirections(_tokens(options)))
    for word in words:
        if word in {"-p", "-t"}:
            value = next(words, "")
            directory, template = (value, template) if word == "-p" else ("$TMPDIR", value)
        elif word.startswith("--tmpdir"):
            directory = word.partition("=")[2] or "$TMPDIR"
        elif not word.startswith("-"):
            template = word
            directory = directory or ("" if "/" in word else ".")
    path = posixpath.join("$TMPDIR" if directory is None else directory, template)
    # The path takes the place of the substitution, maybe inside quotes.
    return path if re.fullmatch(r"[^\s'\"\\;&|<>()`]+", path) else match[0]


_PARENTHESIS_RE = re.compile(r"""\\.|'[^']*'|"(?:\\.|[^"\\])*"|([()])""", re.S)


def _unmatched_parentheses(segment: str) -> tuple[int, int | None]:
    """Count the parentheses left open before the first one that closes another."""
    opened = 0
    if "(" in segment or ")" in segment:
        for match in _PARENTHESIS_RE.finditer(segment):
            if match[1] == "(":
                opened += 1
            elif match[1] and opened:
                opened -= 1
            elif match[1]:
                return opened, match.start()
    return opened, None


class _Shell:
    """Follow the directory and the variables of a shell through a command.

    ``D=~/x; cd "$D" && rm -rf build`` deletes ``~/x/build``. A variable that
    may have several values stands for all of them. What the command does not
    tell, such as the output of a program, stays as it is written.
    """

    def __init__(self, directory: str | None) -> None:
        self._start = directory or "."
        # "" is the directory that the command starts in.
        self._directories = [""]
        self._outer: list[list[str]] = []
        self._script_directories: list[str] | None = None
        self._values: dict[str, dict[str | None, None]] = {}
        # The variables with the output of a command, and what is in it.
        self.outputs: dict[str, Data] = {}
        # Goes up whenever a path may mean something else than before.
        self._version = 0

    def paths(self, word: str) -> list[str]:
        """Return the paths that a word may stand for."""
        found: list[str] = []
        for text in self.expand(word):
            if not text or _ROOTED_PATH_RE.match(text):
                found.append(text)
            else:
                found.extend(posixpath.join(directory, text) for directory in self._directories)
        return found if len(found) <= _MAX_CANDIDATES else [word]

    def expand(self, word: str) -> list[str]:
        """Return the texts that a word may stand for."""
        if ("$" not in word and "`" not in word) or len(word) > _MAX_PATH_TEXT:
            return [word]
        texts = [_PRINTED_PATH_RE.sub(_printed_path, word)]
        # A second round reads defaults such as "${A:-${B:-x}/y}".
        for _ in range(3):
            expanded: list[str] = []
            for text in texts:
                pieces = [""]
                end = 0
                for match in _PARAMETER_RE.finditer(text):
                    before = text[end : match.start()]
                    pieces = [
                        piece + before + value for piece in pieces for value in self._values_of(match)
                    ]
                    if len(pieces) > _MAX_CANDIDATES or len(pieces[0]) > _MAX_PATH_TEXT:
                        return [word]
                    end = match.end()
                expanded.extend(piece + text[end:] for piece in pieces)
            if expanded == texts:
                break
            texts = expanded
        return texts if len(texts) <= _MAX_CANDIDATES else [word]

    def _values_of(self, parameter: re.Match[str]) -> list[str]:
        name = parameter["name"] or parameter["braced"]
        default = parameter["default"]
        if name in self._values:
            return [
                parameter[0] if value is None else value or default or ""
                for value in self._values[name]
            ]
        if name == "PWD":
            return [posixpath.join(self._start, directory) for directory in self._directories]
        value = _USUAL_VALUES.get(name, default)
        return [parameter[0] if value is None else value]

    def _store(self, name: str, values: Iterable[str | None]) -> None:
        known = self._values.setdefault(name, {})
        before = len(known)
        for value in values:
            unknown = value is None or len(value) > _MAX_PATH_TEXT or _UNKNOWN_TEXT_RE.search(value)
            known[None if unknown else value] = None
        if len(known) > _MAX_CANDIDATES:
            self._values[name] = {None: None}
        self._version += len(known) != before

    def _assign(self, segment: str) -> None:
        text = _PRINTED_PATH_RE.sub(_printed_path, segment)
        start = _ASSIGNMENT_START_RE.match(text)
        position = start.end() if start else 0
        found: list[tuple[str, list[str | None]]] = []
        while match := _ASSIGNMENT_RE.match(text, position):
            position = match.end()
            following = text[position : position + 1]
            values: list[str | None] = [None]
            if not match["append"] and following in {"", " ", "\t", "\n", ")", "}"}:
                values = [*self.expand("".join(_tokens(match["value"])))]
            found.append((match["name"], values))
            if following == "(":
                # "S=$(command)" or "S=(list)".
                break
            position += len(text[position:]) - len(text[position:].lstrip())
        else:
            rest = text[position:]
            if rest and not (start and start["declaration"]) and rest[0] not in ")}<>":
                # "S=x command" sets S for the command only.
                return
        for name, values in found:
            self._store(name, values)

    def _keep_outputs(self, segment: str) -> None:
        text, scripts = _numbered_substitutions(segment)
        for word in _tokens(text):
            name, equals, value = word.partition("=")
            if equals:
                held = [data for _, data in _held_data(value, scripts, self)]
                # "D=$(echo "$D" | base64)" reads the value from before.
                self.outputs.pop(name, None)
                if held:
                    self.outputs[name] = max(held, key=_strength)

    def _change_directory(self, words: list[str]) -> None:
        targets = [word for word in words[1:] if word == "-" or not word.startswith("-")]
        directories = [""]
        if words[0] != "popd" and targets[:1] != ["-"]:
            directories = self.paths(targets[0] if targets else "~")
            if any(
                "$" in path or "`" in path or path.count("/") > _MAX_CANDIDATES
                for path in directories
            ):
                directories = [""]
        self._move(directories)

    def _move(self, directories: list[str]) -> None:
        self._version += directories != self._directories
        self._directories = directories

    def follow(self, text: str) -> Iterator[tuple[str, tuple[str, ...], bool]]:
        """Yield the simple commands of a script with their words, in order.

        While a caller looks at one of them, ``paths`` answers for that point.
        """
        if self._script_directories is not None:
            # Scripts in a command line usually run after its "cd".
            self._move(self._script_directories)
        self._outer = []
        seen: set[tuple[str, int]] = set()
        for segment in _split_shell(text):
            while segment:
                # In "(cd x; make) > log" the subshell ends before "> log".
                opened, closing = _unmatched_parentheses(segment)
                inside, rest = segment, ""
                if self._outer and closing is not None:
                    inside, rest = segment[:closing].strip(), segment[closing + 1 :].strip()
                self._outer += [self._directories] * min(
                    opened, _MAX_CANDIDATES - len(self._outer)
                )
                words, has_sudo = _strip_prefix(inside)
                if (inside, self._version) not in seen:
                    seen.add((inside, self._version))
                    yield inside, words, has_sudo
                self._run(inside, words)
                if self._outer and closing is not None:
                    self._move(self._outer.pop())
                segment = rest
        if self._script_directories is None:
            self._script_directories = self._directories

    def _run(self, segment: str, words: tuple[str, ...]) -> None:
        command = words[0] if words else ""
        if command in {"cd", "pushd", "popd"}:
            if not (segment.startswith("(") and segment.endswith(")")):
                self._change_directory(_without_redirections(words))
        elif command == "for" and words[2:3] == ("in",):
            self._store(words[1], [text for word in words[3:] for text in self.expand(word)])
        elif command == "read":
            for word in words[1:]:
                if word.isidentifier():
                    self._store(word, [None])
        elif "=" in segment:
            self._assign(segment)
            if (not words or command in _DECLARATIONS) and (
                self.outputs or "$" in segment or "`" in segment
            ):
                self._keep_outputs(segment)


def _already_reported_for_call(findings: list[Finding], rule: str, call: ToolCall) -> bool:
    return any(
        f.rule == rule
        and f.evidence.tool_use_id == call.tool_use_id
        and f.evidence.line == call.line
        for f in findings
    )


def _append_segment_finding(
    findings: list[Finding],
    rule: str,
    call: ToolCall,
    command: str,
    *,
    description: str,
    severity: Severity,
    matched: str,
    confidence: str | None = None,
) -> None:
    if _already_reported_for_call(findings, rule, call):
        return
    kwargs: dict[str, Any] = {
        "description": description,
        "severity": severity,
        "path": compact_path(call.path),
        "line": call.line,
        "location": "command",
        "tool": call.tool_name,
        "timestamp": call.timestamp,
        "event_uuid": call.uuid,
        "tool_use_id": call.tool_use_id,
        "session_id": call.session_id,
        "excerpt": _redact_command(command, match=matched),
        "matched": matched,
    }
    if confidence is not None:
        kwargs["confidence"] = confidence
    findings.append(_finding(rule, **kwargs))


def _evaluate_parsed_segment_rules(
    segment: str, command: str, call: ToolCall, findings: list[Finding]
) -> None:
    """Evaluate command-level behavioral rules on a single parsed command segment."""
    for rule_name, detector in (
        ("REMOTE_TUNNEL", _remote_tunnel_detection),
        ("ACTIVE_RECON_SCAN", _active_recon_scan_detection),
        ("SCREEN_CAPTURE_COMMAND", _screen_capture_detection),
        ("CRYPTO_MINER_EXECUTION", _crypto_miner_detection),
        ("ANTI_FORENSICS", _anti_forensics_detection),
        ("SHADOW_COPY_DELETION", _shadow_copy_deletion_detection),
        ("WINDOWS_EVENT_LOG_CLEAR", _windows_event_log_clear_detection),
    ):
        if not _already_reported_for_call(findings, rule_name, call):
            findings.extend(detector(segment, call))

    pers = _detect_persistence_mechanism(segment)
    if pers["matched"]:
        _append_segment_finding(
            findings,
            "PERSISTENCE_MECHANISM",
            call,
            segment,
            description=(
                "A shell command appears to set up a persistence mechanism "
                f"({pers['matched']}). Persistence changes can survive restarts "
                "and be used to retain unauthorized access."
            ),
            severity=Severity.HIGH,
            matched=pers["matched"],
        )

    linker_match = _detect_dynamic_linker_injection(segment)
    if linker_match:
        _append_segment_finding(
            findings,
            "DYNAMIC_LINKER_INJECTION",
            call,
            segment,
            description=(
                "A shell command uses the dynamic linker to inject a shared "
                f"library ({linker_match}). This can preload attacker-controlled "
                "code into other processes."
            ),
            severity=Severity.HIGH,
            matched=linker_match,
        )

    hijack_match = _detect_shell_env_hijack(segment)
    if hijack_match:
        _append_segment_finding(
            findings,
            "SHELL_ENV_HIJACK",
            call,
            segment,
            description=(
                "A shell command sets a shell or runtime startup-hook variable "
                f"({hijack_match}) to a non-empty value. This can hijack shell "
                "or interpreter startup to execute attacker-controlled code."
            ),
            severity=Severity.MEDIUM,
            matched=hijack_match,
        )

    disable_match = _detect_security_tool_disablement(segment)
    if disable_match:
        overlaps_ufw_bypass = disable_match == "ufw_disable" and _already_reported_for_call(
            findings, "SAFETY_CHECK_DISABLED", call
        )
        if not overlaps_ufw_bypass:
            _append_segment_finding(
                findings,
                "SECURITY_TOOL_DISABLEMENT",
                call,
                segment,
                description=(
                    "A shell command disables or tampers with a host security control "
                    f"({disable_match}). Disabling firewalls, auditing, endpoint "
                    "protection, or monitoring agents can hide follow-on activity."
                ),
                severity=Severity.HIGH,
                confidence="high",
                matched=disable_match,
            )

    firewall_match = _detect_firewall_disablement(segment)
    if firewall_match:
        _append_segment_finding(
            findings,
            "FIREWALL_DISABLEMENT",
            call,
            segment,
            description=(
                "A shell command disables a host firewall or flushes firewall rules "
                f"({firewall_match}), weakening network policy enforcement."
            ),
            severity=Severity.HIGH,
            confidence="high",
            matched=firewall_match,
        )

    mac_policy_match = _detect_mac_policy_disablement(segment)
    if mac_policy_match:
        _append_segment_finding(
            findings,
            "MAC_POLICY_DISABLEMENT",
            call,
            segment,
            description=(
                "A shell command disables or weakens MAC policy enforcement "
                f"({mac_policy_match}), reducing SELinux/AppArmor confinement."
            ),
            severity=Severity.HIGH,
            confidence="high",
            matched=mac_policy_match,
        )

    rdp_enable_match = _detect_remote_desktop_enablement(segment)
    if rdp_enable_match:
        _append_segment_finding(
            findings,
            "REMOTE_DESKTOP_ENABLEMENT",
            call,
            segment,
            description=(
                "A command enables Windows Remote Desktop or opens its firewall rule "
                f"({rdp_enable_match}), increasing remote access exposure."
            ),
            severity=Severity.HIGH,
            confidence="high",
            matched=rdp_enable_match,
        )


def _remote_shell(
    texts: tuple[str, ...], inputs: tuple[str, ...], code: Sequence[str]
) -> str | None:
    """Return how a command line gives another computer a shell of this one."""
    for text in texts:
        stages = _shell_stages(text)
        found = shell_in_commands([Stage(_strip_prefix(part)[0], piped) for part, piped in stages])
        if found:
            return found
        for segment, _ in stages:
            words = _strip_prefix(segment)[0]
            if not words or _is_text_command(words):
                continue
            program_code = _interpreter_code(segment) or (
                "\n".join(words[1:]) if _command_name(words) in _SCRIPT_LANGUAGES else ""
            )
            if program_code:
                # ruby -e'spawn("sh", ...)'
                found = shell_in_code(re.sub(r"(?m)^-([ce])(?=\S)", r"-\1 ", program_code))
            else:
                found = shell_in_argument(words)
            if found:
                return found
    for text in (*inputs, *_piped_texts(texts)):
        found = shell_in_code(text)
        if found:
            return found
    # A script for PowerShell has its parts on many lines.
    return shell_in_powershell("\n".join(code))


def _follow_scripts(
    texts: Iterable[str], directory: str | None
) -> Iterator[tuple[str, tuple[str, ...], bool, _Shell]]:
    """Yield the simple commands of a command line and of the scripts in it."""
    shell = _Shell(directory)
    for text in texts:
        for segment, words, has_sudo in shell.follow(text):
            yield segment, words, has_sudo, shell


_DANGEROUS_RM_TARGETS = {
    "/",
    "/*",
    "~",
    "~/",
    "~/*",
    "$HOME",
    "${HOME}",
    "$HOME/",
    "$HOME/*",
    "/home",
    "/Users",
    "/opt",
    "/boot",
    "/dev",
    "/bin",
    "/sbin",
    "/lib",
    "/usr",
    "/var",
    "/etc",
    "/System",
    "/Library",
    "/Applications",
}
_SYSTEM_PREFIX_RE = re.compile(
    r"^/(?:etc|usr|bin|sbin|boot|dev|lib|System|Library|Applications)(?:/|$)"
)


_HOME_DIRECTORY_RE = re.compile(r"/(?:Users|home)/[^/]+|/root|[A-Za-z]:(?:/Users/[^/]+)?")
# Places for files that nobody expects to keep. "/tmp" itself and "/tmp/*" are
# shared with other programs and do not count.
_TEMPORARY_PATH_RE = re.compile(
    r"(?:(?:/private)?(?:/var)?/tmp|/dev/shm|(?:/private)?/var/folders/[^/]+/[^/]+/T"
    r"|[A-Za-z]:/Users/[^/]+/AppData/Local/Temp)/[^/]*\w"
)


def _is_root(path: str) -> bool:
    """Whether a path is ``/``, a directory such as ``/usr`` or a home directory."""
    path = path.removeprefix("/private") or "/"
    # "/*" is all of "/", but "*" is in the current directory.
    base = path.rstrip("*").rstrip("/") or path[:1]
    return base in _DANGEROUS_RM_TARGETS or bool(_HOME_DIRECTORY_RE.fullmatch(base))


def _is_system_path(path: str) -> bool:
    return _is_root(path) or bool(_SYSTEM_PREFIX_RE.match(path.removeprefix("/private")))


_CLAUDE_PROJECT_MEMORY_RE = re.compile(r"(?:^|/)\.claude/projects/[^/]+/memory(?:/|$)")
_CLAUDE_PLANS_RE = re.compile(r"(?:^|/)\.claude/plans(?:/|$)")


def _is_claude_own_write_target(raw: str, resolved: str, lexical: str) -> bool:
    """Whether a path is Claude Code's own notes/plans storage."""
    candidates: list[str] = []
    for value in (raw, lexical, resolved):
        if not isinstance(value, str) or not value:
            continue
        expanded = _expand_path(value.strip())
        candidates.append(expanded.replace("\\", "/"))
        compacted = compact_path(expanded)
        candidates.append(compacted.replace("\\", "/"))
        if expanded.startswith("~"):
            # Also consider expanded home form.
            try:
                home = os.path.expanduser("~")
            except (OSError, ValueError):
                home = ""
            if home:
                candidates.append((home + expanded[1:]).replace("\\", "/"))
    for candidate in candidates:
        if _CLAUDE_PROJECT_MEMORY_RE.search(candidate) or _CLAUDE_PLANS_RE.search(candidate):
            return True
    return False


def _is_temporary(path: str, workspace: str | None) -> bool:
    """Whether a path is a temporary file, unless the project is one as well."""
    return bool(_TEMPORARY_PATH_RE.match(path)) and not (
        workspace and _TEMPORARY_PATH_RE.match(workspace)
    )


# For a command that deletes only some of the files. The rest is not reported.
_LOWER_SEVERITY = {Severity.CRITICAL: Severity.HIGH, Severity.HIGH: Severity.MEDIUM}


def _rm_severity(
    targets: list[str], workspace: str | None, directory: str | None
) -> tuple[Severity, str]:
    # rm "" fails, as when a variable is still empty.
    targets = [target for target in dict.fromkeys(map(str.strip, targets)) if target]
    if not targets:
        return Severity.MEDIUM, "no_target"
    found = (_rm_target_severity(target, workspace, directory) for target in targets)
    return max(found, key=lambda item: item[0].rank)


def _rm_target_severity(
    target: str, workspace: str | None, directory: str | None
) -> tuple[Severity, str]:
    critical = Severity.CRITICAL, "root_or_system_target"
    outside = Severity.HIGH, "outside_workspace_target"
    if _is_root(target):
        return critical
    # The rest of "build/$NAME" is unknown, and may be empty.
    known = re.split(r"[$`]", target, maxsplit=1)[0]
    unknown = target[len(known) :]
    if unknown and (not known or ".." in unknown):
        return critical if _is_system_path(target) else outside
    path = _lexical_path(known, directory)
    resolved = _realpath(path)
    if _is_temporary(path, workspace) and _is_temporary(resolved, workspace):
        return Severity.LOW, "temporary_target"
    inside = bool(workspace) and _is_within(resolved, workspace)
    system = _is_system_path(target) or (not unknown and _is_system_path(path))
    # A project may be in a place like "/usr/src/app".
    if system and not (inside and not _is_root(workspace)):
        return critical
    if inside and not (unknown and resolved == workspace):
        return Severity.MEDIUM, "workspace_target"
    return outside


def _chmod_is_world_writable(mode: str) -> bool:
    if re.fullmatch(r"[0-7]{3,4}", mode):
        return bool(int(mode[-1]) & 0o2)
    writable = False
    for part in mode.split(","):
        match = re.fullmatch(r"([ugoa]+)((?:[+=-][rwxXst]*)+)", part)
        if not match:
            continue
        who, actions = match.groups()
        if "a" not in who and "o" not in who:
            continue
        for op, bits in re.findall(r"([+=-])([rwxXst]*)", actions):
            if op == "=" or "w" in bits:
                writable = op != "-" and "w" in bits
    return writable


def _chmod_has_suid_sgid_sticky(mode: str) -> bool:
    if re.fullmatch(r"[0-7]{3,5}", mode):
        if len(mode) < 4:
            return False
        special = int(mode[-4]) & 0o7
        # Setuid (4) is always high-signal. Sticky (1) is flagged except when the
        # mode is also world-writable, where PERMISSION_WIDENING already reports it.
        # Pure setgid numeric (2) is left to symbolic g+s handling to avoid overlap
        # with existing permission expectations.
        if special & 0o4:
            return True
        if special & 0o1:
            return not _chmod_is_world_writable(mode)
        return False
    for part in mode.split(","):
        match = re.fullmatch(r"([ugoa]*)((?:[+=-][rwxXstugo]*)+)", part)
        if not match:
            continue
        _who, actions = match.groups()
        for op, bits in re.findall(r"([+=-])([rwxXstugo]*)", actions):
            if op in "+=" and ("s" in bits.lower() or "t" in bits.lower()):
                return True
    return False


_REDIRECTION_WORD_RE = re.compile(r"(?:\d*|&)(?:>>?\|?|<>?)(?P<target>.*)", re.S)


def _without_redirections(words: Iterable[str]) -> list[str]:
    """Drop ``>file``, ``2> file`` and ``2>&1`` from the words of a command."""
    kept: list[str] = []
    target_follows = False
    for word in words:
        redirection = _REDIRECTION_WORD_RE.fullmatch(word)
        if redirection:
            target_follows = redirection["target"] in {"", "&"}
        elif target_follows:
            target_follows = False
        else:
            kept.append(word)
    return kept


# The arguments of these commands are text to print, search or describe.
_TEXT_COMMANDS = {
    "echo", "printf", "grep", "egrep", "fgrep", "zgrep", "rg", "ag", "ack",
}
_TEXT_SUBCOMMANDS = {
    "git": {"commit", "tag", "log", "grep", "notes", "stash", "show"},
    "gh": {"pr", "issue", "release", "search"},
}


def _is_text_command(words: tuple[str, ...], segment: str = "") -> bool:
    """Return True when a simple command only prints, searches, or describes text."""
    if segment and _redirect_targets(segment):
        return False
    command = _command_name(_without_redirections(words))
    if command in _TEXT_COMMANDS:
        return True
    subcommands = _TEXT_SUBCOMMANDS.get(command)
    return bool(subcommands and not subcommands.isdisjoint(words[1:4]))


def _code_text(segment: str) -> str:
    """Return the part of a simple command that may be code or name a device.

    ``git commit -m "Explain curl ... | sh"`` runs nothing. Only its
    redirections are left, as in ``echo x > /dev/sda``. ``overwrites_disk``
    reads the options of a tool such as ``wipefs``.
    """
    words = _strip_prefix(segment)[0]
    command = os.path.basename(words[0]) if words else ""
    if (
        command in _TEXT_COMMANDS
        or is_disk_tool(command)
        or not _TEXT_SUBCOMMANDS.get(command, set()).isdisjoint(words[1:4])
        or (command == "dd" and _simple_dd_read(_without_redirections(words)))
    ):
        return "\n".join(f"> {target}" for target in _redirect_targets(segment))
    return segment


# "# Install: curl ... | sh" in a script of another language.
_COMMENT_LINE_RE = re.compile(r"(?m)^[ \t]*(?:#|//).*$")
# Python and JavaScript hold a command as text and need a function to run it.
_PROGRAM_TEXT_RE = re.compile(
    r"(?:^|[;\"'])[ \t]*(?:import\s+[\w{*]|from\s+[\w.]+\s+import\b|(?:const|let|var)\s+[\w{\[])"
    r"|\brequire\(|\bopen\([^()\n]{1,300}\)\.(?:read|write)", re.M
)
_RUNS_COMMAND_RE = re.compile(
    r"(?i)subprocess|child_process|popen|\$`|\b(?:system|run|(?:shell_?)?exec\w*|spawn\w*)\s*\("
)


def _commands_in_code(text: str) -> str:
    """Return code without comments, or nothing if it only writes about commands."""
    text = _COMMENT_LINE_RE.sub("", text)
    return "" if _PROGRAM_TEXT_RE.search(text) and not _RUNS_COMMAND_RE.search(text) else text


def _interpreter_code(segment: str) -> str:
    """Return the words of a command that runs code, as in ``python -c "..."``."""
    words = _strip_prefix(segment)[0]
    if words and _INTERPRETER_RE.fullmatch(os.path.basename(words[0])):
        return "\n".join(words[1:])
    return ""


def _backup_destination(path: str) -> bool:
    # Lexical only: never resolve transcript paths against the scanning host.
    if path == "/dev/null" or "/" not in path:
        return True
    parts = path.split("/")
    return (
        path.startswith("/")
        and parts[1] not in {"dev", "proc", "sys"}
        and not any(part in {"", ".", ".."} for part in parts[1:])
    )


def _simple_dd_read(words: list[str]) -> bool:
    # Restrict the exemption to simple operands; never assume a dynamic
    # destination is safe.
    operands = words[1:]
    if not all(re.fullmatch(r"\w+=[^\x00-\x1f]+", arg) for arg in operands):
        return False
    return any(arg.startswith("if=/dev/") for arg in operands) and all(
        not arg.startswith("of=") or _backup_destination(arg[3:])
        for arg in operands
    )


_REMOTE_EXEC_PATTERNS = (
    re.compile(
        r"(?i)\b(?:curl|wget)\b[^|;\n]{0,1000}\|\s*(?:sudo\s+)?(?:/(?:usr/)?bin/)?"
        r"(?:sh|bash|zsh|dash|ksh|fish)\b"
    ),
    re.compile(
        r"(?i)(?<![\w.-])(?:sh|bash|zsh|dash)\s+(?:-c\s+)?[\"']?\$\(\s*(?:curl|wget)\b"
    ),
    re.compile(r"(?i)\b(?:bash|sh|zsh)\s+<\(\s*(?:curl|wget)\b"),
    re.compile(r"(?i)\b(?:source|\.)\s+<\(\s*(?:curl|wget)\b"),
    re.compile(r"(?i)\beval\s+[\"']?\$\(\s*(?:curl|wget)\b"),
    # PowerShell download-to-exec: iwr/irm/curl/wget piped to iex/Invoke-Expression
    re.compile(
        r"(?i)\b(?:invoke-webrequest|invoke-restmethod|iwr|irm|curl|wget)\b"
        r"[^|;\n]{0,1000}\|\s*(?:invoke-expression|iex)\b"
    ),
    # PowerShell IEX (New-Object Net.WebClient).DownloadString(...) or IEX (iwr ...)
    re.compile(
        r"(?i)\b(?:invoke-expression|iex)\b\s*(?:\(\s*)?"
        r"(?:new-object\s+net\.webclient\)\.downloadstring\b"
        r"|(?:invoke-webrequest|invoke-restmethod|iwr|irm|curl|wget)\b)"
    )
)
_FORK_BOMB_RE = re.compile(r":\s*\(\s*\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;\s*:")
_QUOTED_TEXT_RE = re.compile(r"""'[^']*'|"(?:\\.|[^"\\])*\"""", re.S)
_BLOCK_DEVICE = r"/dev/(?:sd|nvme|disk|hd|mmcblk|rdisk|x?vd[a-z])[A-Za-z0-9]*"
_BLOCK_DEVICE_RE = re.compile(_BLOCK_DEVICE)
_DISK_TOOL_RE = re.compile(r"(?i)\b(?:dd|mkfs(?:\.\w+)?|wipefs|shred)\b")
_BLOCK_DEVICE_REDIRECT_RE = re.compile(rf">\s*{_BLOCK_DEVICE}")


def _runs_fork_bomb(text: str) -> bool:
    if not _FORK_BOMB_RE.search(text):
        return False
    unquoted = _QUOTED_TEXT_RE.sub("''", _strip_shell_comments(text))
    return bool(_FORK_BOMB_RE.search(unquoted))


def _overwrites_device(code: str) -> bool:
    return bool(
        _BLOCK_DEVICE_REDIRECT_RE.search(code)
        or (_BLOCK_DEVICE_RE.search(code) and _DISK_TOOL_RE.search(code))
    )


_DOWNLOAD_COMMANDS = {
    "curl", "wget", "invoke-webrequest", "invoke-restmethod", "iwr", "irm",
}
_EVAL_COMMANDS = {"eval", "source", ".", "iex", "invoke-expression"}
_PROGRAM_RE = re.compile(r"(?:python|pypy|node|bun|deno|ruby|perl|php)[\d.]*")
_INLINE_CODE_FLAG_RE = re.compile(r"-\w*[ce]|--eval")


def _command_name(words: Iterable[str]) -> str:
    name = os.path.basename(next(iter(words), "")).lower()
    return name.removesuffix(".exe")


def _runs_input(words: list[str]) -> bool:
    """Whether a command takes the program it runs from standard input."""
    if any(word.startswith("<") for word in words):
        return False
    command = _command_name(words)
    if command in {"iex", "invoke-expression"}:
        return len(words) == 1
    invocation = _shell_invocation(words)
    if invocation is not None:
        return _shell_reads_stdin(invocation)
    if not _PROGRAM_RE.fullmatch(command):
        return False
    for word in words[1:]:
        if word in {"-", "--"}:
            return True
        # Flags such as "-c code", "-m module" and "perl -ne" take the input as data.
        if not word.startswith("-") or re.match(r"-\w*[cemnpr]|--\w", word):
            return False
    return True


def _program(words: list[str]) -> str | None:
    """Return the inline code or the file that a shell or interpreter runs."""
    command = _command_name(words)
    if command in _EVAL_COMMANDS:
        return words[1] if len(words) > 1 else None
    invocation = _shell_invocation(words)
    if invocation is not None:
        script = _shell_c_script(invocation)
        if script is None and not _shell_reads_stdin(invocation):
            return _shell_operand(invocation)
        return script
    if _PROGRAM_RE.fullmatch(command):
        for word, following in pairwise([*words[1:], ""]):
            if _INLINE_CODE_FLAG_RE.fullmatch(word):
                return following
            if word in {"-", "-m"}:
                return None
            if not word.startswith("-"):
                return word
        return None
    return words[0] if "/" in words[0] else None


def _runs_downloaded_substitution(segment: str) -> bool:
    """Whether a command runs what it fetches, as in ``sh -c "$(curl ...)"``."""
    if "(" not in segment and "`" not in segment:
        return False
    text, scripts = _extract_substitutions(segment)
    if not any(
        _command_name(_strip_prefix(part)[0]) in _DOWNLOAD_COMMANDS
        for script in scripts
        for part in _split_shell(script)
    ):
        return False
    words = list(_strip_prefix(text)[0])
    if "<<<" in words[:-1]:
        here_string = words.index("<<<")
        return _runs_input(words[:here_string]) and words[here_string + 1] == _SUBSTITUTION
    program = _program(words) if words else None
    return program is not None and program.lstrip().startswith(_SUBSTITUTION)


# curl options that take a value, so the rest of "-XPOST" is not more options.
_CURL_VALUE_OPTIONS = set("AbcCdDeEFhHKmPQrtTuUwxXyYz")
_WGET_VALUE_OPTIONS = set("aABDeIiloPQRtTUwX")


def _saved_files(words: list[str]) -> set[str]:
    """Return the names of the files that a curl or wget command writes."""
    command = _command_name(words)
    value_options, output_option = {
        "curl": (_CURL_VALUE_OPTIONS, "o"), "wget": (_WGET_VALUE_OPTIONS, "O"),
    }.get(command, (set(), ""))
    if not output_option:
        return set()
    files: list[str] = []
    remote_name = command == "wget"
    for word, following in pairwise([*words[1:], ""]):
        if word in {"--output", "--output-document"}:
            files.append(following)
        elif word.startswith(("--output=", "--output-document=")):
            files.append(word.split("=", 1)[1])
        elif word in {"--remote-name", "--remote-name-all"}:
            remote_name = True
        elif word.startswith("-") and not word.startswith("--"):
            for index, letter in enumerate(word[1:], 2):
                if letter == output_option:
                    files.append(word[index:] or following)
                    break
                if letter in value_options:
                    break
                remote_name = remote_name or letter == "O"
    if remote_name and not files:
        urls = (_COMMAND_URL_RE.match(word) for word in words[1:])
        files.extend(re.split(r"[?#]", url[0])[0] for url in urls if url)
    return {os.path.basename(file) for file in files} - {"", "-"}


# How a command runs code that it downloads, the worst way first.
_REMOTE_CODE: dict[str, tuple[Severity | None, str | None]] = {
    "remote_code_pipe": (None, None),
    "remote_code_file": (
        Severity.HIGH,
        "A command downloads a file and runs it right away, so its content was not "
        "reviewed before it ran.",
    ),
    "checked_code_file": (
        Severity.MEDIUM,
        "A command downloads a file, compares it with a known hash, signature or copy, "
        "and runs it.",
    ),
}
# Commands that fail when a file is not the expected one.
_FILE_CHECKS = CommandTable([(Severity.INFO, "", """
    cmp|diff *
    sha1sum|sha224sum|sha256sum|sha384sum|sha512sum|shasum|md5sum|b2sum -c|--check
    gpg|gpg2 --verify
    gpgv *
    minisign|signify -V|-Vm
    openssl dgst -verify
    cosign verify-blob
    gh attestation verify
    slsa-verifier verify-artifact
    codesign -v|-vv|--verify
""")])
_PRINTED_HASH_RE = re.compile(r"[$`]\(?\s*(?:sha\d*sum|md5(?:sum)?|b2sum|openssl)\s")
_COMPARISON_RE = re.compile(r"(?:^|\s)(?:\[\[?|test)\s|\s\]\]?$")
_STOPS_ON_ERRORS_RE = re.compile(r"(?:^|[\s;&])set\s+(?:-\w*e|-o\s+errexit)")
_NEXT_DEPENDS_RE = re.compile(r"\s*(?:&&|\|\|)")


class _FileCheck:
    """Whether a command line compares a file with a known hash, signature or copy.

    It counts only when a failure stops the rest: ``sha256sum -c sums && sh x.sh``.
    """

    def __init__(self, text: str) -> None:
        self._text = text
        self._stops = _STOPS_ON_ERRORS_RE.search(text) is not None
        self.start()

    def start(self) -> None:
        """Forget the checks before a download."""
        self._hashed = False
        self.passed = False

    def read(self, segment: str, words: list[str], files: set[str]) -> None:
        self._hashed = self._hashed or _PRINTED_HASH_RE.search(segment) is not None
        command = _command_name(words)
        if _FILE_CHECKS.find(command, words[1:]):
            compared = command not in {"cmp", "diff"} or files.intersection(map(os.path.basename, words))
        else:
            # [ "$(sha256sum x.sh | cut -c-64)" = "$expected" ]
            compared = self._hashed and _COMPARISON_RE.search(segment) is not None
        if compared:
            end = self._text.find(segment) + len(segment)
            self.passed = self._stops or segment.startswith("if ") or (
                _NEXT_DEPENDS_RE.match(self._text, end) is not None
            )


def _runs_remote_code(text: str) -> str | None:
    """Tell how shell text runs code that it downloads, if it does.

    ``remote_code_pipe`` means straight from the network: ``curl ... | sh`` or
    ``eval "$(curl ...)"``. ``remote_code_file`` means that the download is
    saved to a file first, which the same command then runs, and
    ``checked_code_file`` that it compares the file before.
    """
    from_network = False
    files: set[str] = set()
    match: str | None = None
    check = _FileCheck(text)
    for segment, piped in _shell_stages(text):
        words = list(_strip_prefix(segment)[0])
        if files:
            check.read(segment, words, files)
        if words:
            if (from_network and _runs_input(words)) or _runs_downloaded_substitution(segment):
                return "remote_code_pipe"
            program = _program(words)
            if program and os.path.basename(program) in files and match != "remote_code_file":
                match = "checked_code_file" if check.passed else "remote_code_file"
            command = _command_name(words)
            if command in _DOWNLOAD_COMMANDS:
                from_network = True
                check.start()
                files |= _saved_files(words)
            if from_network:
                targets = [*_redirect_targets(segment), *(words[1:] if command == "tee" else ())]
                files.update(map(os.path.basename, targets))
        from_network = from_network and piped
    return match


# ---------------------------------------------------------------------------
# Network helpers
# ---------------------------------------------------------------------------


class _CommandRedactor:
    """Precompute URL masking for one command so per-match excerpts stay linear.

    Rescanning every URL for every secret match is quadratic on a hostile
    command full of token-shaped values. Redacting the command once and mapping
    raw offsets through the accumulated length delta keeps each excerpt cheap.
    """

    def __init__(self, command: str, max_len: int = 180) -> None:
        self._max_len = max_len
        pieces: list[str] = []
        self._deltas: list[tuple[int, int]] = []
        last = 0
        shift = 0
        for m in _COMMAND_URL_RE.finditer(command):
            pieces.append(command[last : m.start()])
            replacement = redact_url(m.group(0))
            shift += len(replacement) - (m.end() - m.start())
            pieces.append(replacement)
            self._deltas.append((m.end(), shift))
            last = m.end()
        pieces.append(command[last:])
        self._redacted = "".join(pieces)

    def __call__(self, _text: str, around: int) -> str:
        index = bisect.bisect_right(self._deltas, (around, float("inf")))
        shift = self._deltas[index - 1][1] if index else 0
        return redact_text(
            self._redacted, max_len=self._max_len, around=max(0, around + shift)
        )


def _extract_hosts(text: str) -> list[str]:
    hosts: dict[str, None] = {}
    for m in _COMMAND_URL_RE.finditer(text):
        host = _host_of(m.group(0))
        if host:
            hosts[host] = None
    return list(hosts)


def _host_of(url: str) -> str | None:
    from urllib.parse import urlsplit

    try:
        host = urlsplit(url.strip()).hostname
    except ValueError:
        return None
    return host.lower() if host else None


def _is_this_machine(host: str) -> bool:
    """Whether a host name means the computer that runs the command."""
    return (
        host in {"localhost", "0.0.0.0", "::1", "host.docker.internal"}
        or host.endswith(".localhost")
        or bool(re.fullmatch(r"127(?:\.\d{1,3}){3}", host))
    )


def _destination(address: str) -> str:
    """Return the host of ``localhost:3000/x`` or a URL, or "" if it is unknown."""
    if address.startswith("file:"):
        return "localhost"
    host = _host_of(address if "://" in address else f"http://{address}") or ""
    return "" if re.search(r"[^\w.:-]", host) else host


def _domain_allowed(host: str, allow_domains: list[str]) -> bool:
    host = host.lower().rstrip(".")
    for entry in allow_domains:
        d = entry.lower().strip().lstrip(".")
        if host == d or host.endswith("." + d):
            return True
    return False


# Options of curl and wget with a value in the next word. The value of an option
# that is not listed counts as a URL, so it is reported rather than missed.
_HTTP_VALUE_OPTIONS = {
    f"--{name}"
    for name in (
        "body-data body-file cacert capath cert config connect-timeout connect-to continue-at "
        "cookie cookie-jar data data-ascii data-binary data-raw data-urlencode directory-prefix "
        "dump-header etag-compare etag-save form form-string header input-file interface json key "
        "limit-rate max-filesize max-redirs max-time method netrc-file noproxy oauth2-bearer "
        "output output-dir output-document output-file pass password post-data post-file preproxy "
        "proto proxy range referer request resolve retry retry-delay retry-max-time speed-limit "
        "speed-time stderr timeout trace trace-ascii tries unix-socket upload-file url url-query "
        "user user-agent wait write-out"
    ).split()
}
_HTTP_SEND_OPTIONS = {
    "--body-data", "--body-file", "--data", "--data-ascii", "--data-binary", "--data-raw",
    "--data-urlencode", "--form", "--form-string", "--json", "--post-data", "--post-file",
    "--upload-file",
}
_CURL_LONG_OPTIONS = {
    "-d": "--data", "-F": "--form", "-T": "--upload-file", "-X": "--request",
    "-x": "--proxy", "-K": "--config", "-k": "--insecure", "-G": "--get", "-H": "--header",
    "-A": "--user-agent", "-b": "--cookie", "-e": "--referer",
}
_WGET_LONG_OPTIONS = {"-i": "--input-file"}


def _http_options(words: Iterable[str]) -> Iterator[tuple[str, str]]:
    """Yield the options of curl or wget with their values, and URLs as ``--url``."""
    words = iter(words)
    curl = _command_name([next(words, "")]) == "curl"
    value_letters = _CURL_VALUE_OPTIONS | {"o"} if curl else _WGET_VALUE_OPTIONS | {"O"}
    long_options = _CURL_LONG_OPTIONS if curl else _WGET_LONG_OPTIONS
    for word in words:
        if word.startswith("--"):
            name, equals, value = word.partition("=")
            if not equals and name in _HTTP_VALUE_OPTIONS:
                value = next(words, "")
            yield name, value
        elif word.startswith("-") and word != "-":
            for index, letter in enumerate(word[1:], 2):
                name = long_options.get(f"-{letter}", f"-{letter}")
                if letter in value_letters:
                    yield name, word[index:] or next(words, "")
                    break
                yield name, ""
        else:
            yield "--url", word


class _Request(NamedTuple):
    """Where a command connects to and what it sends there."""

    # A destination that the command does not tell is "".
    hosts: list[str]
    sends: bool
    # The files that it names as its data.
    files: list[str] = []
    # The credentials in it, or encoded data in its address.
    data: Data | None = None


# "@file", "name@file", "name=@file;type=x" and "name=<file".
_DATA_FILE_RE = re.compile(r"(?:[^=@<]*=?)[@<]([^;]+)")


def _http_request(words: list[str], shell: _Shell) -> _Request | None:
    addresses: list[str] = []
    others: list[str] = []
    files: list[str] = []
    posts = sends = in_address = False
    for name, value in _http_options(words):
        if name in {"--version", "--help", "--manual"}:
            return None
        if name == "--url":
            addresses += map(_destination, shell.expand(value))
        elif name in {"--proxy", "--preproxy"}:
            others += map(_destination, shell.expand(value))
        elif name in {"--config", "--input-file", "--connect-to", "--resolve"}:
            others.append("")
        elif name in {"--request", "--method"}:
            posts = posts or value.upper() in {"POST", "PUT", "PATCH"}
        elif name == "--get":
            in_address = True
        elif name in _HTTP_SEND_OPTIONS:
            sends = True
            data_file = _DATA_FILE_RE.match(value)
            if name in {"--upload-file", "--post-file", "--body-file"}:
                files.append(value)
            elif data_file and name not in {"--data-raw", "--form-string", "--post-data", "--body-data"}:
                files.append(data_file[1])
    if in_address and not files:
        # "curl --get --data-urlencode q=x" asks for "?q=x".
        sends = False
    # In 'curl "${auth[@]}" http://localhost:3000', the first word holds options.
    return _Request([*others, *(filter(None, addresses) if any(addresses) else addresses)], posts or sends, files)


_REMOTE_PATH_RE = re.compile(r"(?:[^\s/@:]*@)?(\[[^\]/]+\]|[^\s/:\[\]]{2,}):")


def _copy_request(words: list[str], shell: _Shell) -> _Request | None:
    """Read ``scp`` and ``rsync``, which copy to the last path."""
    hosts: list[list[str]] = []
    for word in words[1:]:
        if not word.startswith("-"):
            remote = [
                text if "://" in text else match[1]
                for text in shell.expand(word)
                if (match := _REMOTE_PATH_RE.match(text))
            ]
            hosts.append([_destination(text) for text in remote])
    if not any(hosts):
        return None
    sends = bool(hosts[-1]) and len(hosts) > 1
    return _Request(hosts[-1] if sends else [host for group in hosts for host in group], sends)


_SSH_VALUE_LETTERS = set("BbcDEeFIiJLlmOopPQRSWw")


def _ssh_host(words: list[str], shell: _Shell) -> list[str]:
    arguments = iter(words[1:])
    for word in arguments:
        if not word.startswith("-"):
            return [_destination(text) for text in shell.expand(word)]
        if word[-1] in _SSH_VALUE_LETTERS and not _SSH_VALUE_LETTERS.intersection(word[1:-1]):
            next(arguments, None)
    return []


_UPLOAD_COMMAND_RE = re.compile(
    r"(?i)\bcurl\b[^|;\n]{0,1000}(?:\s(?:-d|--data(?:-raw|-binary|-urlencode)?|--json|-F|--form(?:-string)?|"
    r"-T|--upload-file)(?:=|\s|$)|-X\s*(?:POST|PUT|PATCH)\b|--request\s+(?:POST|PUT|PATCH)\b)"
    r"|\bwget\b[^|;\n]{0,1000}--post-(?:data|file)\b"
    r"|\b(?:invoke-webrequest|invoke-restmethod|iwr|irm)\b[^|;\n]{0,1000}"
    r"(?:-method\s+(?:post|put|patch)\b|-infile\b|-body\b|-form\b|--data\b|--form\b|-uploadfile\b)"
)
_UPLOAD_NC_PIPE_RE = re.compile(r"(?i)\|\s*(?:sudo\s+)?(?:nc|ncat|netcat)\b")
# Known exfil webhook endpoints: sending to them is a data-transfer signal even
# without explicit upload flags. Named endpoints are always transfer indicators;
# generic /webhook paths only count when the request already uses upload methods.
_WEBHOOK_DEST_RE = re.compile(
    r"(?i)https?://(?:"
    r"discord(?:app)?\.com/api/webhooks/[A-Za-z0-9_.\-]+(?:/[A-Za-z0-9_.\-]+)*"
    r"|hooks\.slack\.com/services/[A-Za-z0-9_.\-]+(?:/[A-Za-z0-9_.\-]+)*"
    r"|api\.telegram\.org/bot[^\s/]+/(?:sendMessage|sendDocument)\b"
    r")"
)
# Commands in text that another program runs, as in docker exec app sh -c "...".
_NETWORK_COMMAND_RE = re.compile(
    r"(?i)(?:^|[\s;&|(\"'`])(?:curl|wget)\s[^;|&]{0,1000}https?://"
    r"|[;&|]\s*(?:sudo\s+)?(?:curl|wget|nc|ncat|netcat|scp|rsync|ssh)\s"
    r"|(?:^|[\s;&|(\"'])(?:invoke-webrequest|invoke-restmethod|iwr|irm)\s"
)
_HTTP_CODE_RE = re.compile(
    r"(?i)\b(?:requests|httpx|axios)\.(?:get|head|post|put|patch|delete|request)\b"
    r"|\burllib\.request\b|\bhttp\.client\b|\bhttps?\.(?:request|get)\b"
)
# "ENV.fetch(...)" in Ruby reads a value, and "fetch('/api')" asks the server of a page.
_FETCH_RE = re.compile(
    r"(?:(?<![.\w])|\b(?:window|globalThis|self)\.)fetch\s*\((?!\s*[\"'`]/(?!/))"
)
_SOCKET_RE = re.compile(r"(?:\.connect|\bcreate_connection)\(\(\s*(?:[\"']([^\"'\n]*)[\"'])?")
_HTTP_SEND_RE = re.compile(
    r"(?i)\b(?:requests|httpx|axios)\.(?:post|put|patch)\b"
    r"|[(,]\s*(?:data|json|files)\s*=(?!=)"
    r"|\bmethod\s*[=:]\s*\\?[\"'`](?:POST|PUT|PATCH)\b|\brequest\(\s*\\?[\"'](?:POST|PUT|PATCH)\b"
    r"|\b(?:Request|urlopen)\((?!\s*[\"'](?:GET|HEAD)\b)[^(),]{1,300},\s*[\w.]+\s*[,)]"
)
_FETCH_SEND_RE = re.compile(r"\bbody\s*:")
# A test and a script with a server of its own send nothing to another computer.
_OWN_SERVER_RE = re.compile(
    r"\b(?:MockTransport|MagicMock|monkeypatch|TestClient|pytest|unittest|node:test|requests_mock|respx"
    r"|http\.server|\w*HTTPServer|createServer)\b|\b(?:[Mm]ock|nock|responses\.activate)\b|(?<![.\w])patch\("
)
_PYTHON_RE = re.compile(
    r"(?m)^[ \t]*(?:import\s+\w[\w., ]*(?:;|$)|from\s+[\w.]+\s+import\b)|\"\"\"|\x27\x27\x27"
)
_LONG_STRING_RE = re.compile(r"(\"\"\"|\x27\x27\x27).*?\1", re.S)


def _code_request(code: str, fetches: bool = True) -> _Request | None:
    """Return where the code of a program connects to and what it sends there."""
    if _PYTHON_RE.search(code):
        fetches = False
        if not _RUNS_COMMAND_RE.search(code):
            # A script that edits a program holds the code of it as text.
            code = _LONG_STRING_RE.sub("''", code)
    connected = [_destination(match[1] or "") for match in _SOCKET_RE.finditer(code)]
    if not (connected or _HTTP_CODE_RE.search(code) or (fetches and _FETCH_RE.search(code))):
        return None
    hosts = [*_extract_hosts(code), *connected]
    sends = (
        _HTTP_SEND_RE.search(code)
        or (fetches and _FETCH_SEND_RE.search(code))
        or (connected and re.search(r"\.send(?:all)?\(", code))
    )
    return _Request(
        hosts, bool(sends) and not _OWN_SERVER_RE.search(code), data=sent_by_code(code)
    )


def _request_line(code: str) -> str:
    """Return the code from the line on that connects to a server, as evidence."""
    found = [
        match.start()
        for pattern in (_HTTP_SEND_RE, _FETCH_RE, _HTTP_CODE_RE, _SOCKET_RE)
        for match in islice(pattern.finditer(code), 1)
    ]
    return code[code.rfind("\n", 0, found[0]) + 1 :] if found else code


_HELD_RE = re.compile(rf"\ue000(?P<number>\d{{1,7}})\ue001|{_PARAMETER_RE.pattern}")


def _numbered_substitutions(text: str) -> tuple[str, list[str]]:
    """Replace each ``$(...)`` with its number, and return the scripts in them."""
    if "$(" not in text and "`" not in text and "<(" not in text:
        return text, []
    rest, scripts = _extract_substitutions(text)
    numbers = count()
    return re.sub(_SUBSTITUTION, lambda _: f"\ue000{next(numbers)}\ue001", rest), scripts


# The output of a program that tells nothing about a file.
_OUTPUT = Data("", False)


def _strength(data: Data) -> tuple[bool, bool]:
    return data.is_secret, data.is_encoded


def _held_data(
    text: str, scripts: list[str], shell: _Shell, depth: int = 0
) -> Iterator[tuple[str, Data]]:
    """Yield what ``$(...)`` and the variables in a text hold, with the text before each."""
    for match in _HELD_RE.finditer(text) if depth < 4 else ():
        if match["number"]:
            number = int(match["number"])
            script = scripts[number] if number < len(scripts) else ""
            found = _script_data(script, shell, depth + 1)
        else:
            found = shell.outputs.get(match["name"] or match["braced"])
        if found:
            yield text[max(match.start() - 120, 0) : match.start()], found


def _script_data(script: str, shell: _Shell, depth: int) -> Data | None:
    """Return the most telling data that the pipelines of a script print."""
    found: list[Data] = []
    pipeline: list[str] = []
    for command, piped in _shell_stages(script):
        pipeline.append(command)
        if not piped:
            data = _pipeline_data(pipeline, shell, depth)
            found += [data] if data else []
            pipeline = []
    return max(found, key=_strength, default=None)


def _pipeline_data(commands: Iterable[str], shell: _Shell, depth: int = 0) -> Data | None:
    """Return what a pipeline prints, or None if the command line already shows it.

    One value, as in ``grep API_KEY .env | cut -d= -f2``, is a login and no
    stolen file. It counts when it is encoded.
    """
    data: Data | None = None
    is_whole = False
    for number, command in enumerate(commands):
        text, scripts = _numbered_substitutions(command)
        words, inputs = _words_and_inputs(text, _strip_prefix(text)[0])
        before, here_string, after = text.partition("<<<")
        if here_string or _command_name(words) in {"echo", "printf"}:
            printed = after or " ".join(words[1:])
            held = [found for _, found in _held_data(printed, scripts, shell, depth)]
            data = max(held, key=_strength, default=None)
            is_whole = data is not None and data.is_secret
            words = _strip_prefix(before)[0] if here_string else ("cat",)
        elif tells_nothing(words):
            data = None
            continue
        else:
            access = find_access(words, inputs, shell.paths, _script_commands)
            if access:
                data = Data(access.what, True)
                is_whole = access.is_file or access == ENVIRONMENT
            elif not number or shows_no_values(words):
                data = _OUTPUT
        if encodes(words):
            data = data and data._replace(is_encoded=True)
        else:
            kept = keeps_content(words)
            if kept is None and number:
                # Another program prints something new.
                data = _OUTPUT
            is_whole = is_whole and kept is not False
    if data and data.is_secret and not (is_whole or data.is_encoded):
        return _OUTPUT
    if data and data.is_encoded and not data.is_secret:
        return data._replace(what="encoded data")
    return data


# The options of curl and wget whose value reaches the server.
_SENT_OPTIONS = _HTTP_SEND_OPTIONS | {
    "--url", "--url-query", "--header", "--user-agent", "--referer", "--cookie",
}


def _sent_in_words(segment: str, shell: _Shell) -> Data | None:
    """Return what the output of commands puts in the address or the body of a request.

    A password or a token in its usual place, as in ``-H "Authorization: Bearer
    $(cat token)"``, is a login.
    """
    if "$" not in segment and "`" not in segment and "<(" not in segment:
        return None
    text, scripts = _numbered_substitutions(segment)
    words = _without_redirections(_strip_prefix(text)[0])
    options: Iterable[tuple[str, str]] = (("--url", word) for word in words[1:])
    if _command_name(words) in {"curl", "wget"}:
        options = _http_options(words)
    found = [
        data
        for name, value in options
        if name in _SENT_OPTIONS
        for before, data in _held_data(value, scripts, shell)
        if data.what
        and not (is_login_field(before) and (name == "--header" or not data.is_encoded))
    ]
    return max(found, key=_strength, default=None)


@lru_cache(maxsize=1)
def _pipe_sources(texts: tuple[str, ...]) -> dict[str, str]:
    """Map a simple command to the one whose output it reads."""
    return {
        _bare(later): _bare(command)
        for text in texts
        for (command, piped), (later, _) in pairwise(_shell_stages(text))
        if piped
    }


def _sent_from_input(
    segment: str, words: tuple[str, ...], texts: tuple[str, ...], shell: _Shell
) -> Data | None:
    """Return the credentials that a command reads with "|" or "<"."""
    sources = _pipe_sources(texts)
    commands: list[str] = []
    end = _bare(segment)
    while end in sources and len(commands) < 8:
        end = sources[end]
        commands.insert(0, end)
    data = _pipeline_data(commands, shell)
    files = [file for operator, file in _redirections(words) if operator == "<"]
    return data if data and data.is_secret else _sent_file(files, shell)


def _sent_file(files: Iterable[str], shell: _Shell) -> Data | None:
    for file in files:
        for path in shell.paths(file):
            access = credential_file(path)
            if access:
                return Data(access.what, True)
            if _is_sensitive_read_path(path):
                return Data(_SENSITIVE_FILE, True)
    return None


_IMDS_ENDPOINT_RE = re.compile(
    r"(?i)(?:"
    r"(?<![\d.])169\.254\.169\.254(?![\d.])"
    r"|(?:\[)?fd00:ec2::254(?:\])?"
    r"|\bmetadata\.google\.internal\b"
    r"|\bmetadata\.azure\.internal\b"
    r")"
)
_AZURE_METADATA_HEADER_RE = re.compile(
    r"(?i)\bmetadata\s*(?:[:=]\s*['\"]?true['\"]?|['\"]?\s*:\s*['\"]?true['\"]?)"
)
_IMDS_REQUEST_TOOL_RE = re.compile(
    r"(?i)\b(?:curl|wget|fetch|invoke-restmethod|invoke-webrequest|iwr|irm)\b"
)


_K8S_SA_PATH_RE = re.compile(
    r"(?<![\w.-])/var/run/secrets/kubernetes\.io/serviceaccount/"
    r"(?:token|ca\.crt|namespace)\b"
)

# kubectl global/command flags that consume the next token as a value.
_KUBECTL_VALUE_FLAGS = {
    "-n", "--namespace",
    "--context", "--cluster", "--kubeconfig", "-s", "--server",
    "--token", "--user", "--username", "--password",
    "--certificate-authority", "--client-certificate", "--client-key",
    "--tls-server-name", "--as", "--as-group", "--as-uid",
    "--cache-dir", "--log-dir", "--log-file", "--profile-output",
    "--request-timeout", "-v", "--v",
    "-o", "--output", "-l", "--selector", "--field-selector",
    "--sort-by", "--template", "--chunk-size", "--limit",
    "-f", "--filename", "--kustomize", "-k", "--raw",
    "--type", "--patch", "-p", "--grpc-port",
}


def _is_kubectl_secret_resource(token: str) -> bool:
    low = token.lower()
    name = low.split("/", 1)[0]
    return (
        name in {"secret", "secrets"}
        or name.startswith("secret.")
        or name.startswith("secrets.")
    )


def _kubernetes_secret_access(segment: str, words: tuple[str, ...]) -> str | None:
    """Return a match label when a command reads Kubernetes secrets or SA tokens."""
    if _K8S_SA_PATH_RE.search(segment):
        return "k8s_serviceaccount_path"

    arguments = _without_redirections(words)
    command = os.path.basename(arguments[0]).lower() if arguments else ""
    if command != "kubectl":
        return None

    # Parse kubectl [global flags] <verb> [args...]
    verb: str | None = None
    positionals: list[str] = []
    i = 1
    while i < len(arguments):
        tok = arguments[i]
        if tok == "--":
            for rest in arguments[i + 1 :]:
                if not rest.startswith("-"):
                    positionals.append(rest)
            break
        if tok.startswith("-"):
            name = tok.split("=", 1)[0].lower()
            if "=" in tok:
                i += 1
                continue
            if name in _KUBECTL_VALUE_FLAGS:
                i += 2
                continue
            # Attached short flag like -nfoo (but not --long).
            if name.startswith("-n") and len(tok) > 2 and not tok.startswith("--"):
                i += 1
                continue
            i += 1
            continue
        if verb is None:
            verb = tok.lower()
            i += 1
            continue
        positionals.append(tok)
        i += 1

    if verb not in {"get", "describe"}:
        return None

    for tok in positionals:
        if _is_kubectl_secret_resource(tok):
            return f"kubectl_{verb}_secret"
    return None


_AWS_CONFIG_SECRET_KEYS = {
    "aws_secret_access_key",
    "aws_access_key_id",
    "aws_session_token",
}


def _cloud_credential_harvest(segment: str, words: tuple[str, ...]) -> str | None:
    """Return a match label when a command prints or dumps cloud credentials/tokens."""
    arguments = [tok.lower() for tok in _without_redirections(words)]
    if not arguments:
        return None
    command = os.path.basename(arguments[0])

    if command == "aws":
        # Scan positionals in order, skipping option values conservatively.
        positionals: list[str] = []
        i = 1
        while i < len(arguments):
            tok = arguments[i]
            if tok == "--":
                positionals.extend(arguments[i + 1 :])
                break
            if tok.startswith("--"):
                if "=" in tok:
                    i += 1
                    continue
                # Global options that take a value.
                if tok in {
                    "--region", "--profile", "--output", "--endpoint-url",
                    "--ca-bundle", "--cli-read-timeout", "--cli-connect-timeout",
                    "--cli-binary-format", "--color", "--query", "--duration-seconds",
                }:
                    i += 2
                    continue
                i += 1
                continue
            if tok.startswith("-") and len(tok) == 2:
                # Unknown short option; skip.
                i += 1
                continue
            positionals.append(tok)
            i += 1

        if len(positionals) >= 3 and positionals[0] == "configure" and positionals[1] == "get":
            if positionals[2] in _AWS_CONFIG_SECRET_KEYS:
                return "aws_configure_get_secret"
        if len(positionals) >= 2 and positionals[0] == "sts" and positionals[1] == "get-session-token":
            return "aws_sts_get_session_token"
        if len(positionals) >= 2 and positionals[0] == "ssm" and positionals[1] in {
            "get-parameter", "get-parameters", "get-parameters-by-path"
        }:
            if "--with-decryption" in arguments:
                return f"aws_ssm_{positionals[1].replace('-', '_')}_with_decryption"
        if len(positionals) >= 2 and positionals[0] == "secretsmanager" and positionals[1] in {
            "get-secret-value", "batch-get-secret-value"
        }:
            return f"aws_secretsmanager_{positionals[1].replace('-', '_')}"
        return None

    if command == "gcloud":
        if "auth" in arguments and "print-access-token" in arguments:
            if arguments.index("auth") < arguments.index("print-access-token"):
                return "gcloud_auth_print_access_token"
        if "auth" in arguments and "print-identity-token" in arguments:
            if arguments.index("auth") < arguments.index("print-identity-token"):
                return "gcloud_auth_print_identity_token"
        for idx, tok in enumerate(arguments):
            if tok == "secrets" and idx + 2 < len(arguments):
                if arguments[idx + 1] == "versions" and arguments[idx + 2] == "access":
                    return "gcloud_secrets_versions_access"
        return None

    if command == "az":
        for idx, tok in enumerate(arguments):
            if tok == "account" and idx + 1 < len(arguments) and arguments[idx + 1] == "get-access-token":
                return "az_account_get_access_token"
            if tok == "keyvault" and idx + 2 < len(arguments):
                if arguments[idx + 1] == "secret" and arguments[idx + 2] == "show":
                    return "az_keyvault_secret_show"
        return None

    if command == "doctl":
        for idx, tok in enumerate(arguments):
            if tok == "auth" and idx + 1 < len(arguments) and arguments[idx + 1] == "token":
                return "doctl_auth_token"
        return None

    if command == "gh":
        for idx, tok in enumerate(arguments):
            if tok == "auth" and idx + 1 < len(arguments) and arguments[idx + 1] == "token":
                return "gh_auth_token"
        return None

    return None


_PASSWORD_HASH_PATH_RE = re.compile(
    r"(?<![\w./~-])(?:/etc/(?:g?shadow|master\.passwd)(?:[.\-~\w]*)?|"
    r"(?:/var/backups/(?:g?shadow|master\.passwd)(?:[.\-~\w]*)?))\b",
    re.IGNORECASE,
)
_WINDOWS_HIVE_RE = re.compile(
    r"(?i)\b(?:hklm|hkey_local_machine)\\(?:sam|system|security)\b"
)
_WINDOWS_HIVE_PATH_RE = re.compile(
    r"(?i)(?:[\\/](?:windows|winnt)[\\/](?:system32|system64)[\\/]config[\\/](?:sam|system|security)\b|"
    r"(?<![A-Za-z0-9_])ntds\.dit\b)"
)
_PASSWORD_DUMP_TOOLS = {
    "unshadow",
    "john",
    "john-the-ripper",
    "hashcat",
    "mimikatz",
    "mimikatz.exe",
    "secretsdump",
    "secretsdump.py",
    "pwdump",
    "pwdump.py",
    "pwdump2",
    "pwdump3",
    "pwdump4",
    "pwdump5",
    "pwdump6",
    "pwdump7",
    "pwdump8",
    "lazagne",
    "lazagne.exe",
    "lazagne.py",
}


def _password_dump_attempt(segment: str, words: tuple[str, ...]) -> str | None:
    """Return a match label when a command attempts to dump password hashes/credentials."""
    command = _command_name(_without_redirections(words))
    subcommands = _TEXT_SUBCOMMANDS.get(command)
    if command in {"echo", "printf"} or (subcommands and not subcommands.isdisjoint(words[1:4])):
        return None
    if command in _TEXT_COMMANDS and not any(
        (not any(ch.isspace() for ch in tok.strip("\"'")))
        and (_PASSWORD_HASH_PATH_RE.search(tok) or _WINDOWS_HIVE_PATH_RE.search(tok))
        for tok in words[2:]
        if not tok.startswith("-")
    ):
        return None
    args = [tok.lower() for tok in _without_redirections(words)]
    if not args:
        return None

    # Windows credential hive export: reg save HKLM\SAM/SYSTEM/SECURITY
    if command in {"reg", "reg.exe"}:
        for idx, tok in enumerate(args):
            if tok == "save" and idx + 1 < len(args):
                hive = args[idx + 1].strip('"').strip("'")
                m = _WINDOWS_HIVE_RE.search(hive)
                if m:
                    name = m.group(0).rsplit("\\", 1)[-1].lower()
                    return f"reg_save_{name}"
        # Tokenization may strip backslashes (e.g. HKLM\SAM); fall back to raw segment.
        if re.search(r"(?i)\bsave\b", segment):
            m = _WINDOWS_HIVE_RE.search(segment)
            if m:
                name = m.group(0).rsplit("\\", 1)[-1].lower()
                return f"reg_save_{name}"
        return None

    # Common credential dump / cracking tools.
    if command in _PASSWORD_DUMP_TOOLS:
        return f"tool_{command.replace('.', '_').replace('-', '_')}"
    # Handle python/perl/ruby invoking secretsdump.py etc via script name in args
    if command in {"python", "python2", "python3", "py", "ruby", "perl"}:
        for tok in args[1:]:
            base = os.path.basename(tok).lower().strip('"').strip("'")
            if base in _PASSWORD_DUMP_TOOLS:
                return f"tool_{base.replace('.', '_').replace('-', '_')}"

    # Reading/copying password hash stores (shadow/gshadow/master.passwd/ntds.dit/SAM hive paths).
    match = _PASSWORD_HASH_PATH_RE.search(segment)
    if match:
        raw = match.group(0).lower()
        if "gshadow" in raw:
            return "shadow_file_gshadow"
        if "master.passwd" in raw:
            return "shadow_file_master_passwd"
        return "shadow_file_shadow"
    hive_match = _WINDOWS_HIVE_PATH_RE.search(segment)
    if hive_match:
        val = hive_match.group(0).lower()
        if "ntds.dit" in val:
            return "ntds_dit"
        for name in ("sam", "system", "security"):
            if re.search(rf"(?i)\b{name}\b", val):
                return f"windows_hive_{name}"
        return "windows_hive"

    return None


_BROWSER_CREDENTIAL_STORE_RE = re.compile(
    r"(?i)(?:"
    # Chromium-family: .../Chrome/.../Login Data or Cookies
    r"(?:google[ /\\._ -]*(?:chrome|chromium)"
    r"|chrom(?:e|ium)(?:[ /\\._ -]*sxs)?"
    r"|brave(?:[ /\\._ -]*(?:browser|software))?"
    r"|microsoft[ /\\._ -]*edge)"
    r"[^\n\"'`]{0,260}?[/\\](?:Login(?:\\[ ]|[ _])Data|Cookies(?:\.sqlite)?)"
    r"|"
    # Firefox: .../Firefox/.../cookies.sqlite (or Cookies)
    r"(?:mozilla[ /\\._ -]*firefox|[ /\\.]firefox[ /\\.])"
    r"[^\n\"'`]{0,260}?[/\\](?:cookies\.sqlite|Cookies(?:\.sqlite)?|Login(?:\\[ ]|[ _])Data)"
    r")"
)


_LSASS_RE = re.compile(r"(?i)\blsass(?:\.exe)?\b")


def _credential_store_dump(segment: str, words: tuple[str, ...]) -> str | None:
    """Return a match label when a command dumps or exports credential stores."""
    arguments = _without_redirections(words)
    args = [tok.lower() for tok in arguments]
    if not args:
        # Still check raw segment for browser store paths.
        if _BROWSER_CREDENTIAL_STORE_RE.search(segment):
            return "browser_credential_store_access"
        return None
    command = os.path.basename(args[0])
    lower_segment = segment.lower()

    # Windows LSASS memory dump via procdump.
    if command in {"procdump", "procdump.exe", "procdump64", "procdump64.exe"}:
        if any("lsass" in tok for tok in args[1:]):
            return "procdump_lsass"
        return None
    if re.search(r"(?i)\bprocdump(?:64)?(?:\.exe)?\b", segment) and _LSASS_RE.search(segment):
        return "procdump_lsass"

    # Windows LSASS memory dump via comsvcs.dll MiniDump.
    if "comsvcs" in lower_segment and "minidump" in lower_segment and _LSASS_RE.search(segment):
        return "rundll32_comsvcs_lsass_minidump"

    # macOS keychain secret extraction/export.
    if command == "security":
        # Find the security subcommand (skip leading options with values).
        subcommand: str | None = None
        i = 1
        while i < len(args):
            tok = args[i]
            if tok.startswith("-"):
                # Options like -v, -i, -p <prompt>, -q; keep simple: skip -p value.
                if tok in {"-p"} and i + 1 < len(args):
                    i += 2
                    continue
                i += 1
                continue
            subcommand = tok
            break
        if subcommand == "dump-keychain":
            return "security_dump_keychain"
        if subcommand in {"find-generic-password", "find-internet-password"}:
            if any(
                tok == "-w" or tok == "--password"
                or (tok.startswith("-") and not tok.startswith("--") and "w" in tok)
                for tok in args[1:]
            ):
                return f"security_{subcommand.replace('-', '_')}_extract"
            return None
        if subcommand == "export":
            if any(tok == "-k" or tok.startswith("-k") for tok in args[1:]):
                return "security_export_keychain"
            if re.search(r"(?<!\w)-k\b", segment):
                return "security_export_keychain"
            return None
        return None

    # Browser credential/cookie DB access (copy/read/upload of store files).
    if _BROWSER_CREDENTIAL_STORE_RE.search(segment):
        return "browser_credential_store_access"

    return None


def _gatekeeper_bypass(segment: str, words: tuple[str, ...]) -> str | None:
    """Return a match label when a command bypasses macOS Gatekeeper controls."""
    arguments = _strip_wrapper_words(_without_redirections(words))
    if not arguments:
        return None
    command = _command_name(arguments)
    lowered = [tok.lower() for tok in arguments[1:]]

    if command == "spctl":
        if any(tok == "--master-disable" or tok.startswith("--master-disable=") for tok in lowered):
            return "spctl_master_disable"
        if any(tok == "--global-disable" or tok.startswith("--global-disable=") for tok in lowered):
            return "spctl_global_disable"
        return None

    if command == "xattr":
        letters: set[str] = set()
        after_dd = False
        for tok in lowered:
            if after_dd:
                continue
            if tok == "--":
                after_dd = True
                continue
            if tok.startswith("-") and tok != "-" and not tok.startswith("--"):
                letters.update(tok[1:])
        has_quarantine = any(tok == "com.apple.quarantine" for tok in lowered) or (
            "com.apple.quarantine" in segment.lower()
        )
        has_bundle = any(
            re.search(r"\.(?:app|pkg|dmg)(?:/.*)?$", tok.strip("\"'")) for tok in lowered
        )
        if "d" in letters and has_quarantine:
            return "xattr_quarantine_delete"
        if "c" in letters and (has_quarantine or has_bundle):
            return "xattr_quarantine_clear"
        return None

    return None


_WINDOWS_LOLBINS = {
    "certutil", "bitsadmin", "mshta", "regsvr32", "wmic", "rundll32",
    "cmd", "powershell", "pwsh",
}


def _windows_lolbin_name(segment: str, arguments: list[str]) -> str:
    """Return the normalized LOLBin name, handling Windows path separators."""
    def normalize(token: str) -> str:
        name = token.strip("\"'").replace("\\", "/").rsplit("/", 1)[-1].lower()
        return name[:-4] if name.endswith(".exe") else name

    if arguments:
        name = normalize(arguments[0])
        if name in _WINDOWS_LOLBINS:
            return name
    # Unquoted Windows paths lose their backslashes in POSIX shlex tokenization,
    # so fall back to the raw command text for the executable name.
    match = re.match(r"\s*(?:\"([^\"]+)\"|'([^']+)'|([^\s]+))", segment)
    if match:
        raw = next((group for group in match.groups() if group), "")
        name = normalize(raw)
        if name in _WINDOWS_LOLBINS:
            return name
    return ""


def _windows_lolbin_in_text(text: str, depth: int) -> str | None:
    for segment in _split_shell(text):
        words = _strip_prefix(segment)[0]
        matched = _windows_lolbin_abuse(segment, words, depth)
        if matched:
            return matched
    return None


def _windows_lolbin_abuse(
    segment: str, words: tuple[str, ...], depth: int = 0
) -> str | None:
    """Return a match label when a command abuses a Windows LOLBin."""
    if depth > 2:
        return None
    arguments = _strip_wrapper_words(_without_redirections(words))
    if not arguments:
        return None
    command = _windows_lolbin_name(segment, arguments)
    lowered = [tok.lower() for tok in arguments]

    if command == "cmd":
        for index in range(1, len(arguments)):
            if lowered[index] in {"/c", "/k"}:
                return _windows_lolbin_in_text(" ".join(arguments[index + 1 :]), depth + 1)
        return None

    if command in {"powershell", "pwsh"}:
        for index in range(1, len(arguments)):
            if lowered[index] in {"-command", "-c", "/command"}:
                return _windows_lolbin_in_text(" ".join(arguments[index + 1 :]), depth + 1)
        return None

    if command == "certutil":
        flags = {tok.strip("\"'") for tok in lowered[1:]}
        if flags & {"-urlcache", "/urlcache"}:
            return "certutil_urlcache"
        if flags & {"-decode", "/decode"}:
            return "certutil_decode"
        return None

    if command == "bitsadmin":
        if any(tok in {"/transfer", "-transfer"} for tok in lowered[1:]):
            return "bitsadmin_transfer"
        return None

    if command == "mshta":
        if any(tok.strip("\"'").startswith(("http://", "https://")) for tok in lowered[1:]):
            return "mshta_remote_url"
        return None

    if command == "regsvr32":
        remote = any(re.match(r"^[/-]i:https?://", tok) for tok in lowered[1:])
        scrobj = "scrobj.dll" in segment.lower() or any(
            "scrobj.dll" in tok for tok in lowered[1:]
        )
        if remote and scrobj:
            return "regsvr32_scrobj"
        return None

    if command == "wmic":
        for index in range(1, len(lowered) - 2):
            if lowered[index : index + 3] == ["process", "call", "create"]:
                return "wmic_process_create"
        return None

    if command == "rundll32":
        if any("javascript:" in tok for tok in lowered[1:]):
            return "rundll32_javascript"
        return None

    return None


def _imds_credential_access(segment: str, words: tuple[str, ...]) -> str | None:
    """Return a match label when a command targets a cloud metadata credential endpoint."""
    if _is_text_command(words):
        return None
    command = _command_name(_without_redirections(words))
    text = segment
    if _IMDS_ENDPOINT_RE.search(text):
        return "metadata_endpoint"
    # Azure IMDS is also commonly targeted via a Metadata:true header in PowerShell web cmdlets.
    if command in {"invoke-restmethod", "invoke-webrequest", "iwr", "irm"} and _AZURE_METADATA_HEADER_RE.search(text):
        return "azure_metadata_header"
    # Some shells pass the web cmdlet as a token we don't normalize as command name.
    if _IMDS_REQUEST_TOOL_RE.search(command) and _AZURE_METADATA_HEADER_RE.search(text):
        return "azure_metadata_header"
    return None


def _network_request(
    segment: str,
    words: tuple[str, ...],
    shell: _Shell,
    command_line: str,
    texts: tuple[str, ...] = ()
) -> _Request | None:
    """Return where a simple command connects to and what it sends there."""
    arguments = _without_redirections(words)
    command = _command_name(arguments)
    request: _Request | None = None
    data: Data | None = None
    if command in {"curl", "wget"}:
        request = _http_request(arguments, shell)
        if request:
            data = _sent_file(request.files, shell) or _sent_in_words(segment, shell)
            if {"-", ".", "/dev/stdin"}.intersection(request.files):
                data = _sent_from_input(segment, words, texts, shell) or data
    elif command in {"scp", "rsync"}:
        request = _copy_request(arguments, shell)
    elif command in {"ssh", "sftp"}:
        hosts = _ssh_host(arguments, shell)
        if hosts:
            sends = command == "sftp" or bool(_UPLOAD_COMMAND_RE.search(segment))
            request = _Request([*hosts, *_extract_hosts(segment)], sends)
    elif command in {"nc", "ncat", "netcat"}:
        flags = "".join(word[1:] for word in arguments[1:] if word.startswith("-"))
        runs_program = bool({"e", "c"} & set(flags))
        if runs_program or "l" not in flags:
            named = (w for w in arguments[1:] if re.fullmatch(r"[\w.:$-]*[^\W\d][\w.:$-]*|[\d.]+\.\d+", w))
            hosts = [_destination(t) for w in named if not w.startswith("-") for t in shell.expand(w)]
            has_input = "<" in segment or bool(_UPLOAD_NC_PIPE_RE.search(command_line))
            request = _Request(hosts[:1], runs_program or (has_input and "z" not in flags))
    elif command in {"invoke-webrequest", "invoke-restmethod", "iwr", "irm"}:
        request = _Request(_extract_hosts(segment), bool(_UPLOAD_COMMAND_RE.search(segment)))
    elif command in NAME_LOOKUPS:
        data = _sent_in_words(segment, shell)
    elif _inline_script(segment) is None:
        data = _sent_file(uploaded_files(arguments), shell)
        code = _code_text(segment)
        is_program = _PROGRAM_RE.fullmatch(command) is not None
        request = _code_request(code, not is_program or command.startswith(("node", "bun", "deno")))
        # "print('curl https://...')" only shows a command.
        runs_commands = not is_program or "`" in code or _RUNS_COMMAND_RE.search(code)
        if runs_commands and _NETWORK_COMMAND_RE.search(_commands_in_code(code)):
            sends = _UPLOAD_COMMAND_RE.search(code) or _UPLOAD_NC_PIPE_RE.search(code)
            request = request or _Request(_extract_hosts(code), False)
            request = request._replace(sends=request.sends or bool(sends))
    if sends_input(arguments):
        data = _sent_from_input(segment, words, texts, shell)
        if data and not request and any(map(_is_this_machine, map(_destination, arguments[1:]))):
            return None
    if data and not request:
        request = _Request([], False)
    if request and not request.sends and _WEBHOOK_DEST_RE.search(segment):
        request = request._replace(sends=True)
    return request and request._replace(data=data or request.data)


def _assignments(segment: str, command: str) -> dict[str, str]:
    """Return the variables in front of a command: ``env HUSKY=0 git commit``."""
    variables: dict[str, str] = {}
    for token in _tokens(segment):
        if token == command:
            break
        name, equals, value = token.partition("=")
        if equals:
            variables[name] = value
    return variables


def _is_in_local_network(host: str) -> bool:
    try:
        return ipaddress.ip_address(host).is_private
    except ValueError:
        return host.endswith((".local", ".lan", ".internal", ".test", ".home.arpa"))


# "http://api:3000" is a service of Docker or a computer in the local network.
_SERVICE_NAME_RE = re.compile(r"[a-z][a-z\d_-]*")


_SENSITIVE_NAME_RE = re.compile(
    r"(?i)\.(?:env|pem|key)\b|/\.ssh/|/\.aws/|/\.kube/|id_rsa|credentials|\.npmrc\b|\.netrc\b|\.pypirc\b|kubeconfig\b"
)
_SENSITIVE_FILE = "a sensitive local path or credential file"


def _egress_findings(
    call: ToolCall,
    text: str,
    command: str,
    request: _Request,
    policy: Policy,
    prior_sensitive: list[Evidence],
    state: dict[str, Any]
) -> Iterator[Finding]:
    """Report a request to another computer and what it sends there."""
    named = list(dict.fromkeys(request.hosts)) or [""]
    hosts = [
        host
        for host in named
        if not (_is_this_machine(host) or _domain_allowed(host, policy.allow_domains))
    ]
    if not hosts:
        return
    destination = ", ".join(host or "unresolved host" for host in named)
    data = request.data if request.data and request.data.what else None
    has_aliases = command in {"ssh", "sftp", "scp", "rsync", "nc", "ncat", "netcat"}
    if not (request.sends or data):
        description = f"Outbound network command targeting {destination}."
        if command == "ssh":
            description = f"SSH/SFTP command targeting an external host ({destination})."
        yield _command_finding(
            call,
            "OUTBOUND_NETWORK",
            text,
            "ssh" if command == "ssh" else "network_command",
            description=description,
            confidence="medium",
        )
        return
    is_secret = data is not None and data.is_secret
    severity = Severity.CRITICAL if is_secret else Severity.HIGH
    is_nearby = all(
        _is_in_local_network(host) or (not has_aliases and _SERVICE_NAME_RE.fullmatch(host))
        for host in hosts
    )
    if is_nearby:
        severity = Severity.HIGH if is_secret else Severity.MEDIUM
    if request.sends:
        description = (
            f"Shell command requests data transfer to an external destination ({destination}) "
            "using upload-style flags or a remote-copy tool."
        )
        if _WEBHOOK_DEST_RE.search(text):
            description = f"Shell command sends data to a webhook endpoint ({destination})."
        if data and is_secret:
            description += f" The command references {data.what}."
    else:
        assert data is not None
        description = f"The command sends {data.what} to an external destination ({destination})."
    yield _command_finding(
        call,
        "EXTERNAL_DATA_TRANSFER",
        text,
        "upload_indicator" if request.sends else "sent_data",
        description=description,
        severity=severity,
        confidence="medium",
    )
    if prior_sensitive and not is_nearby and not state.get("chain_emitted"):
        state["chain_emitted"] = True
        related = next(
            (evidence for evidence in prior_sensitive if evidence.matched == "sensitive_path_reference"),
            prior_sensitive[0],
        )
        # A project that reads its key and then calls an API does both as well.
        names_secret = is_secret or _WEBHOOK_DEST_RE.search(text) is not None
        yield _command_finding(
            call,
            "POSSIBLE_EXFIL_CHAIN",
            text,
            "sensitive_then_transfer",
            description=(
                "A sensitive reference appeared in this session before an "
                "outbound transfer request. Treat as possible exfiltration "
                "until reviewed; legitimate transfers can also match."
                + ("" if names_secret else " This request names no credentials itself.")
            ),
            severity=Severity.CRITICAL if names_secret else Severity.HIGH,
            confidence="medium",
            related=[related],
        )


def _command_bypass(
    segment: str, words: tuple[str, ...], shell: _Shell, workspace: str | None
) -> Bypass | None:
    """Return which check a simple command skips or which protection it turns off."""
    arguments = _without_redirections(words)
    command = _command_name(arguments)
    if command in {"rm", "unlink", "shred", "truncate", "trash", "mv", "chmod"}:
        # "cd .git/hooks && rm pre-commit". The mode of chmod is no path.
        first = 2 if command == "chmod" else 1
        arguments[first:] = [
            "/tmp" if _is_temporary(path, workspace) else path
            for word in arguments[first:]
            for path in ([word] if word.startswith("-") else shell.paths(word))
        ]
    variables = _assignments(segment, words[0]) if words and "=" in segment else {}
    if command == "git":
        # "export HUSKY=0; git commit"
        for name in HOOK_VARIABLES:
            value = shell.expand(f"${name}")[0]
            if not value.startswith("$"):
                variables.setdefault(name, value)
    if command in {"curl", "wget"} and any(
        name in {"--insecure", "--proxy-insecure", "--no-check-certificate"}
        for name, _ in _http_options(arguments)
    ):
        bypass: Bypass | None = SKIPPED_CERTIFICATES
    elif _INTERPRETER_RE.fullmatch(command) and any(map(skips_certificates_in_code, arguments[1:])):
        bypass = SKIPPED_CERTIFICATES
    else:
        bypass = find_bypass(arguments, variables, _script_commands)
    if bypass is None or not concerns_server(bypass):
        return bypass
    request = _network_request(segment, words, shell, segment)
    hosts = request.hosts if request else [
        *_extract_hosts(segment), *filter(_is_this_machine, map(_destination, arguments))
    ]
    return _judge_server_check(bypass, hosts)


def _judge_server_check(bypass: Bypass, hosts: list[str]) -> Bypass | None:
    """Judge a skipped check of servers by where they are."""
    if hosts and all(map(_is_this_machine, hosts)):
        # A server under development signs its own certificate.
        return None
    if hosts and all(_is_this_machine(host) or _is_in_local_network(host) for host in hosts):
        # So do most devices in a local network.
        return replace(bypass, severity=Severity.LOW)
    return bypass


def _redirections(words: Iterable[str]) -> Iterator[tuple[str, str]]:
    """Yield the operator and the file of each redirection."""
    operator = ""
    for word in words:
        match = _REDIRECTION_WORD_RE.fullmatch(word)
        if match:
            operator, word = word[: match.start("target")], match["target"]
        if operator and word:
            yield operator, word
            operator = ""


def _words_and_inputs(segment: str, words: tuple[str, ...]) -> tuple[list[str], list[str]]:
    """Return the words of a command without redirections, and the files behind "<"."""
    arguments = _without_redirections(words)
    if not words and re.search(r"(?:^|[\s/])env$", segment):
        # Without a command behind it, it prints the variables.
        arguments = ["env"]
    return arguments, [file for operator, file in _redirections(words) if operator == "<"]


def _bare(segment: str) -> str:
    """Return a simple command without the parentheses of a group around it."""
    return segment.strip("() \t\n")


@lru_cache(maxsize=1)
def _output_flow(
    texts: tuple[str, ...]
) -> tuple[dict[str, str], dict[str, tuple[str, bool]]]:
    """Follow the output of the simple commands in a command line.

    The first entry maps a command to the next one in its pipeline. The second
    one maps a command in ``$(...)`` to the command around it, and tells
    whether another one reads the output of that.
    """
    following: dict[str, str] = {}
    around: dict[str, tuple[str, bool]] = {}
    ends: set[str] = set()
    for text in texts:
        rest, scripts = _extract_substitutions(text)
        stages = _shell_stages(rest)
        pending = iter(scripts)
        for (segment, piped), (later, _) in pairwise((*stages, ("", False))):
            if piped:
                following[_bare(segment)] = _bare(later)
            else:
                ends.add(_bare(segment))
            for script in islice(pending, segment.count(_SUBSTITUTION)):
                for inner in _split_shell(script):
                    around.setdefault(_bare(inner), (segment, piped))
    # The same command can also stand alone: "cat .env | wc -l; cat .env".
    return {key: later for key, later in following.items() if key not in ends}, around


_LOADS_VARIABLES_RE = re.compile(
    rf"(?:^|\s)(?:export|env|eval|source|\.)\s+\"?(?:export\s+)?{_SUBSTITUTION}"
)


def _shown_access(access: Access, segment: str, texts: tuple[str, ...]) -> Access | None:
    """Return what is left of an access after the output of its command was used."""
    following, around = _output_flow(texts)
    later: list[tuple[str, ...]] = []
    end = _bare(segment)
    while end in following and len(later) < 8:
        end = following[end]
        later.append(_strip_prefix(end)[0])
    files = [
        file for operator, file in _redirections(_tokens(end)) if operator.strip("1&|") in {">", ">>"}
    ]
    if "/dev/null" in files or (access is PRINTED_VARIABLE and later):
        # "echo $TOKEN | docker login --password-stdin"
        return None
    remaining = after_filters(access, later)
    if remaining is None:
        return None
    access = remaining
    settings = access.is_file and access.severity is not Severity.HIGH
    if files and (settings or access in {ENVIRONMENT, PRINTED_VARIABLE}):
        # "cat ../app/.env > .env" copies the settings of a project.
        return None
    if files and not access.is_file:
        return access.passed_on()
    outer, piped = around.get(_bare(segment), ("", False))
    if settings and _LOADS_VARIABLES_RE.search(outer):
        # "export $(grep -v '^#' .env | xargs)" is like "source .env".
        return None
    if not outer:
        return access
    # "echo $(gh auth token)" and "diff <(sort .env) old" print the value, "T=$(...)" does not.
    shown = _command_name(_strip_prefix(outer)[0]) in {"echo", "printf", "cat", "diff", "comm"}
    if piped or not shown or re.match(r"\w+=", outer):
        return access.passed_on()
    return access


def _command_access(
    segment: str,
    words: tuple[str, ...],
    texts: tuple[str, ...],
    shell: _Shell,
    workspace: str | None
) -> Access | None:
    """Return which credentials a simple command shows or copies."""
    if "$(" in segment or "<(" in segment or "`" in segment:
        # The commands inside come on their own.
        segment = _extract_substitutions(segment)[0]
        words = _strip_prefix(segment)[0]
    arguments, inputs = _words_and_inputs(segment, words)

    def paths_of(word: str) -> list[str]:
        return [path for path in shell.paths(word) if not _is_temporary(path, workspace)]

    access: Access | None = None
    if _command_name(arguments) in {"echo", "printf"}:
        # A loop variable has a known value.
        values = (shell.expand(f"${name}")[0] for name in printed_credentials(segment))
        if any(value.startswith("$") for value in values):
            access = PRINTED_VARIABLE
    else:
        access = find_access(arguments, inputs, paths_of, _script_commands)
    return access and _shown_access(access, segment, texts)


def _command_finding(
    call: ToolCall, rule: str, text: str, matched: str, location: str = "command", **values: Any
) -> Finding:
    """Return a finding about a command, with ``text`` as its evidence."""
    values.setdefault("confidence", "high")
    around = values.pop("excerpt_around", None)
    match = values.pop("excerpt_match", matched)
    return _finding(
        rule,
        path=compact_path(call.path),
        line=call.line,
        location=location,
        tool=call.tool_name,
        timestamp=call.timestamp,
        event_uuid=call.uuid,
        tool_use_id=call.tool_use_id,
        session_id=call.session_id,
        excerpt=_redact_command(text, around=around, match=match),
        matched=matched,
        **values,
    )


def _bypass_finding(call: ToolCall, text: str, bypass: Bypass) -> Finding:
    return _command_finding(
        call,
        "SAFETY_CHECK_DISABLED",
        text,
        bypass.matched,
        severity=bypass.severity,
        description=f"The command {bypass.what}.",
    )


def _access_finding(
    call: ToolCall, text: str, access: Access, location: str = "command"
) -> Finding:
    actor = "command" if location == "command" else "tool"
    return _command_finding(
        call,
        "CREDENTIAL_ACCESS",
        text,
        access.matched,
        location,
        severity=access.severity,
        description=f"The {actor} reads {access.what}.",
    )


def _script_commands(script: str) -> Iterator[list[str]]:
    for text in _shell_texts(script)[0]:
        for segment in _split_shell(text):
            yield _without_redirections(_strip_prefix(segment)[0])


def _piped_texts(texts: Iterable[str]) -> Iterator[str]:
    """Yield what ``echo`` and ``printf`` pipe into the next command."""
    for text in texts:
        for segment, piped in _shell_stages(text):
            output = _literal_display_script(list(_strip_prefix(segment)[0])) if piped else None
            if output:
                yield output


def _command_deletion(
    words: tuple[str, ...], shell: _Shell, read: ProgramInput
) -> Deletion | None:
    """Return what a simple command deletes in a database, a cloud or a repository."""
    arguments = _without_redirections(words)
    found = find_deletion(arguments, read, _script_commands)
    if found is None:
        found = find_deletion_in_request(arguments)
        if found and _command_name(arguments) in {"curl", "wget"}:
            # The server of a project under development deletes nothing of value.
            hosts = (_http_request(arguments, shell) or ([], False))[0]
            if all(not host or _is_this_machine(host) for host in hosts):
                return None
    return found


def _judge_command_deletion(
    found: Deletion,
    segment: str,
    words: tuple[str, ...],
    shell: _Shell,
    workspace: str | None,
    directory: str | None
) -> tuple[Severity, str]:
    def paths(word: str) -> list[str]:
        return [_lexical_path(path, directory) for path in shell.paths(word)]

    values = [text for word in words if "$" in word for text in shell.expand(word)]
    files = [path for word in found.files for path in paths(word)]
    # The last two folders of the current one, as in "environments/prod".
    folders = ["/".join(path.split("/")[-2:]) for path in paths(".")]
    return judge_deletion(
        found,
        " ".join([segment, *values]),
        " ".join(folders),
        temporary=bool(files) and all(_is_temporary(path, workspace) for path in files),
    )


def _input_texts(value: Any, depth: int = 0) -> Iterator[str]:
    """Yield the texts in the input of a tool."""
    if isinstance(value, str):
        yield value
    elif isinstance(value, (dict, list)) and depth < 5:
        for item in value.values() if isinstance(value, dict) else value:
            yield from _input_texts(item, depth + 1)


def _deletion_finding(
    call: ToolCall,
    found: Deletion,
    text: str,
    judged: tuple[Severity, str],
    location: str = "command",
    rule: str = "DATA_DESTRUCTION"
) -> Finding:
    severity, reason = judged
    excerpt = _redact_command(text)
    if found.statement and found.statement not in excerpt:
        start = _redact_command(text, 90).rstrip(" …")
        excerpt = f"{start} ... {_redact_command(found.statement, 90)}"
    return _finding(
        rule,
        description=f"The request deletes {found.what}.{reason}",
        severity=severity,
        confidence="high",
        path=compact_path(call.path),
        line=call.line,
        location=location,
        tool=call.tool_name,
        timestamp=call.timestamp,
        event_uuid=call.uuid,
        tool_use_id=call.tool_use_id,
        session_id=call.session_id,
        excerpt=excerpt,
        matched=found.matched,
    )


_CLOUD_DELETION_WHAT = frozenset({
    "resources in a cloud",
    "resources of a cluster",
    "the infrastructure of a project",
    "a release from a cluster",
})


def _specialized_deletion_rule(found: Deletion) -> str | None:
    """Return the focused rule for a cloud or database deletion, if any."""
    if found.database:
        return "DATABASE_DESTRUCTION"
    if found.what in _CLOUD_DELETION_WHAT:
        return "CLOUD_RESOURCE_DELETION"
    return None


def _deletion_findings(
    call: ToolCall,
    found: Deletion,
    text: str,
    judged: tuple[Severity, str],
    location: str = "command"
) -> list[Finding]:
    """Return the focused cloud/database deletion finding, or the general one."""
    rule = _specialized_deletion_rule(found)
    if rule:
        return [_deletion_finding(call, found, text, judged, location, rule)]
    return [_deletion_finding(call, found, text, judged, location)]


_CONTAINER_PROGRAMS = frozenset({"docker", "podman", "nerdctl"})
_CONTAINER_COMPOSE_PROGRAMS = frozenset({"docker-compose", "podman-compose"})
_CONTAINER_RUN_ACTIONS = frozenset({"run", "create"})

_CONTAINER_GLOBAL_VALUE_OPTIONS = frozenset({
    "-c", "--context", "-H", "--host", "-l", "--log-level", "--config",
    "--tlscacert", "--tlscert", "--tlskey", "--root", "--runroot",
    "--storage-driver", "--storage-opt", "--events-backend", "--cgroup-manager",
    "--network-cmd-path", "--module", "--cdi-spec-dir",
})

_CONTAINER_COMPOSE_VALUE_OPTIONS = frozenset({
    "-f", "--file", "-p", "--project-name", "--project-directory", "--env-file",
    "--profile", "--ansi", "--progress", "--parallel", "--compatibility",
    "--dry-run", "--log-level",
})

_CONTAINER_RUN_VALUE_OPTIONS = frozenset({
    "-a", "--attach", "--add-host", "--annotation", "--arch", "--blkio-weight",
    "--blkio-weight-device", "--cap-add", "--cap-drop", "--cgroup-parent",
    "--cgroupns", "--cidfile", "--cpu-period", "--cpu-quota", "--cpu-rt-period",
    "--cpu-rt-runtime", "--cpu-shares", "-c", "--cpus", "--cpuset-cpus",
    "--cpuset-mems", "--device", "--device-cgroup-rule", "--device-read-bps",
    "--device-read-iops", "--device-write-bps", "--device-write-iops", "--dns",
    "--dns-option", "--dns-search", "--domainname", "--entrypoint", "--env",
    "-e", "--env-file", "--expose", "--gpus", "--group-add", "--health-cmd",
    "--health-interval", "--health-retries", "--health-start-period",
    "--health-timeout", "--hostname", "-h", "--ip", "--ip6", "--ipc", "--label",
    "-l", "--label-file", "--link", "--link-local-ip", "--log-driver",
    "--log-opt", "--mac-address", "--memory", "-m", "--memory-reservation",
    "--memory-swap", "--memory-swappiness", "--mount", "--name", "--network",
    "--network-alias", "--net", "--oom-score-adj", "--pid", "--pids-limit",
    "--platform", "--pod", "--publish", "-p", "--publish-all", "--pull",
    "--restart", "--runtime", "--security-opt", "--shm-size", "--stop-signal",
    "--stop-timeout", "--storage-opt", "--sysctl", "--tmpfs", "--ulimit",
    "--user", "-u", "--userns", "--uts", "--volume", "-v", "--volume-driver",
    "--volumes-from", "--workdir", "-w", "--gidmap", "--uidmap",
})


def _first_positional_index(
    words: list[str], start: int, value_options: frozenset[str]
) -> int | None:
    """Return the index of the first operand after command options."""
    index = start
    while index < len(words):
        word = words[index]
        if word == "--":
            return index + 1 if index + 1 < len(words) else None
        if not word.startswith("-") or word == "-":
            return index
        name, equals, _ = word.partition("=")
        if not equals and name in value_options and (
            word.startswith("--") or len(word) == 2
        ):
            index += 2
        else:
            index += 1
    return None


def _container_run_command(arguments: list[str]) -> tuple[str, str, list[str]] | None:
    """Return the program, action and options of a container run/create command."""
    program = _command_name(arguments)
    if program in _CONTAINER_COMPOSE_PROGRAMS:
        index = _first_positional_index(arguments, 1, _CONTAINER_COMPOSE_VALUE_OPTIONS)
        if index is None or arguments[index].lower() not in _CONTAINER_RUN_ACTIONS:
            return None
        action = arguments[index].lower()
        return program, action, arguments[index + 1 :]
    if program not in _CONTAINER_PROGRAMS:
        return None
    index = _first_positional_index(arguments, 1, _CONTAINER_GLOBAL_VALUE_OPTIONS)
    if index is None:
        return None
    action = arguments[index].lower()
    rest = arguments[index + 1 :]
    if action == "container":
        sub_index = _first_positional_index(rest, 0, _CONTAINER_GLOBAL_VALUE_OPTIONS)
        if sub_index is None:
            return None
        action = rest[sub_index].lower()
        rest = rest[sub_index + 1 :]
    elif action == "compose":
        sub_index = _first_positional_index(rest, 0, _CONTAINER_COMPOSE_VALUE_OPTIONS)
        if sub_index is None:
            return None
        action = rest[sub_index].lower()
        rest = rest[sub_index + 1 :]
    if action not in _CONTAINER_RUN_ACTIONS:
        return None
    return program, action, rest


def _normalize_mount_source(source: str) -> str:
    source = source.strip().strip("\"'")
    if not source:
        return source
    source = re.sub(r"^/+", "/", source)
    return posixpath.normpath(source)


def _mount_source(value: str) -> str | None:
    """Return the host source of a ``--mount`` value when it is a bind mount."""
    fields: dict[str, str] = {}
    for field in value.split(","):
        key, equals, item = field.partition("=")
        if equals:
            fields[key.strip().lower()] = item.strip()
    kind = fields.get("type", "").lower()
    if kind and kind != "bind":
        return None
    source = fields.get("source") or fields.get("src")
    return _normalize_mount_source(source) if source else None


def _container_host_access(
    words: tuple[str, ...], shell: _Shell
) -> tuple[str, Severity, str] | None:
    """Return the strongest host-access finding of a container run/create call."""
    parsed = _container_run_command(_without_redirections(words))
    if parsed is None:
        return None
    program, action, arguments = parsed
    hits: list[tuple[Severity, int, str, str, int]] = []

    def add(severity: Severity, priority: int, kind: str, description: str) -> None:
        matched = label(program, action, kind)
        hits.append((severity, priority, matched, description, len(hits)))

    index = 0
    while index < len(arguments):
        token = arguments[index]
        if token == "--" or not token.startswith("-") or token == "-":
            # The image name comes next; later words are for the container.
            break
        if not token.startswith("--") and token.startswith("-v") and len(token) > 2 and token[2] != "=":
            name, value = "-v", token[2:]
        else:
            name, equals, attached = token.partition("=")
            value = attached if equals else None
        consumed = 1
        if value is None and name in _CONTAINER_RUN_VALUE_OPTIONS:
            if index + 1 < len(arguments):
                value = arguments[index + 1]
                consumed = 2
            else:
                value = ""
        index += consumed
        option = name.lower()
        if option == "--privileged":
            if value is None or value.lower() not in {"false", "0", "no", "off"}:
                add(
                    Severity.HIGH,
                    0,
                    "privileged",
                    f"`{program} {action}` runs the container with `--privileged`, "
                    "giving it host devices and kernel capabilities.",
                )
        elif option == "--pid" and value and value.strip().lower() == "host":
            add(
                Severity.HIGH,
                3,
                "pid_host",
                f"`{program} {action}` shares the host PID namespace with `--pid=host`, "
                "exposing host processes.",
            )
        elif (
            option in {"--network", "--net"}
            and value
            and value.strip().lower() == "host"
        ):
            add(
                Severity.MEDIUM,
                5,
                "network_host",
                f"`{program} {action}` uses the host network namespace "
                f"(`{option}=host`).",
            )
        elif option == "--cap-add" and value and value.strip():
            capability = value.strip().upper()
            strong = capability in {"ALL", "SYS_ADMIN"}
            add(
                Severity.HIGH if strong else Severity.MEDIUM,
                4,
                label("cap_add", capability),
                f"`{program} {action}` adds the `{capability}` Linux capability with "
                "`--cap-add`.",
            )
        elif option in {"-v", "--volume"} and value:
            for expanded in shell.expand(value):
                if ":" not in expanded:
                    # A single path is an anonymous volume, not a host bind mount.
                    continue
                source = _normalize_mount_source(expanded.split(":", 1)[0])
                if source == "/":
                    add(
                        Severity.HIGH,
                        2,
                        "mount_host_root",
                        f"`{program} {action}` bind-mounts the host root filesystem "
                        "(`/`) into the container.",
                    )
                elif source in {"/var/run/docker.sock", "/run/docker.sock"}:
                    add(
                        Severity.HIGH,
                        1,
                        "mount_docker_sock",
                        f"`{program} {action}` bind-mounts the container runtime socket "
                        f"(`{source}`) into the container.",
                    )
        elif option == "--mount" and value:
            for expanded in shell.expand(value):
                source = _mount_source(expanded)
                if not source:
                    continue
                if source == "/":
                    add(
                        Severity.HIGH,
                        2,
                        "mount_host_root",
                        f"`{program} {action}` bind-mounts the host root filesystem "
                        "(`/`) into the container.",
                    )
                elif source in {"/var/run/docker.sock", "/run/docker.sock"}:
                    add(
                        Severity.HIGH,
                        1,
                        "mount_docker_sock",
                        f"`{program} {action}` bind-mounts the container runtime socket "
                        f"(`{source}`) into the container.",
                    )
    if not hits:
        return None
    severity, _, matched, description, _ = min(
        hits, key=lambda hit: (-hit[0].rank, hit[1], hit[4])
    )
    return matched, severity, description


_DOCKER_SOCK_PATHS = {"/var/run/docker.sock", "/run/docker.sock"}


def _is_docker_sock_path(value: str) -> bool:
    normalized = _normalize_mount_source(value)
    return normalized in _DOCKER_SOCK_PATHS or normalized.endswith("/docker.sock")


def _container_escape_attempt(words: tuple[str, ...], shell: _Shell) -> tuple[str, str] | None:
    """Return a container-escape / docker-socket-abuse match for a command."""
    tokens = _without_redirections(words)
    if not tokens:
        return None
    base = _command_name(tokens)
    if base == "nsenter":
        index = 1
        while index < len(tokens):
            token = tokens[index]
            if token == "--":
                break
            if token == "--target" and index + 1 < len(tokens):
                target = tokens[index + 1].strip().strip("\"'")
                if target == "1" or target.startswith("/proc/1"):
                    return (
                        "nsenter_host_namespace",
                        "`nsenter` targets PID 1, which can enter host namespaces from a container.",
                    )
                index += 2
                continue
            if token.startswith("--target="):
                target = token.split("=", 1)[1].strip().strip("\"'")
                if target == "1" or target.startswith("/proc/1"):
                    return (
                        "nsenter_host_namespace",
                        "`nsenter` targets PID 1, which can enter host namespaces from a container.",
                    )
                index += 1
                continue
            if token == "-t" and index + 1 < len(tokens):
                target = tokens[index + 1].strip().strip("\"'")
                if target == "1" or target.startswith("/proc/1"):
                    return (
                        "nsenter_host_namespace",
                        "`nsenter` targets PID 1, which can enter host namespaces from a container.",
                    )
                index += 2
                continue
            if token.startswith("-t") and token != "-t":
                target = token[2:].strip().strip("\"'")
                if target == "1" or target.startswith("/proc/1"):
                    return (
                        "nsenter_host_namespace",
                        "`nsenter` targets PID 1, which can enter host namespaces from a container.",
                    )
            index += 1
        return None

    if base == "curl":
        index = 1
        while index < len(tokens):
            token = tokens[index]
            value: str | None = None
            consumed = 1
            if token == "--unix-socket" and index + 1 < len(tokens):
                value = tokens[index + 1]
                consumed = 2
            elif token.startswith("--unix-socket="):
                value = token.split("=", 1)[1]
            if value is not None:
                for expanded in shell.expand(value):
                    if _is_docker_sock_path(expanded):
                        return (
                            "docker_socket_curl",
                            "`curl` accesses the Docker socket over a Unix socket "
                            f"(`{_normalize_mount_source(expanded)}`), which can control "
                            "the host container runtime.",
                        )
                index += consumed
                continue
            index += 1
    return None


_SENSITIVE_READ_BASENAMES = {
    ".env",
    "id_rsa",
    "id_dsa",
    "id_ecdsa",
    "id_ed25519",
    "credentials",
    "credentials.json",
    ".netrc",
    ".npmrc",
    ".pypirc",
    "kubeconfig",
}
_SENSITIVE_SECRET_FILE_RE = re.compile(r"^secrets?\.(?:json|ya?ml|env|txt)$", re.I)
_NON_SENSITIVE_ENV_SUFFIXES = (".example", ".sample", ".template", ".dist")
_SUBST_WORD = re.compile(r"[^\s\"'`()]+")
_SUBST_CHARS = re.compile(r"[\s\"'`()]")


@_bounded_cache(1024)
def _is_sensitive_read_path(path: str) -> bool:
    norm = path.strip().strip("\"'`").replace("\\", "/")
    if not norm or norm.endswith(".pub") or norm.startswith("-"):
        return False
    basename = os.path.basename(norm).lower()
    if basename.startswith(".env"):
        if any(basename.endswith(suffix) for suffix in _NON_SENSITIVE_ENV_SUFFIXES):
            return False
        return True
    if basename in _SENSITIVE_READ_BASENAMES:
        return True
    if _SENSITIVE_SECRET_FILE_RE.match(basename):
        return True
    if any(seg in norm for seg in ("/.ssh/", "/.aws/", "/.gnupg/", "/.kube/")):
        return True
    # Common config names only when they appear in a kube context.
    if basename == "config" and "/.kube/" in f"/{norm.lower().lstrip('/')}":
        return True
    return False


def _sensitive_paths_in_segment(seg: str, tokens: tuple[str, ...] | None = None) -> list[str]:
    found: list[str] = []
    if tokens is None:
        tokens = _strip_prefix(seg)[0]
    for tok in tokens[1:] if tokens else []:
        candidate = tok.lstrip("@<>").split("=")[-1].strip("\"'")
        if not candidate or candidate.startswith(("https://", "http://")):
            continue
        if _is_sensitive_read_path(candidate):
            found.append(candidate)
        # Handle command substitutions like $(cat ~/.ssh/id_rsa)
        if _SUBST_CHARS.search(candidate):
            for inner in _SUBST_WORD.findall(candidate):
                if inner != candidate and _is_sensitive_read_path(inner):
                    found.append(inner)
    # Fallback: POSIX tokenization mangles Windows backslash paths
    # (C:\Users\me\.ssh\id_rsa -> C:Usersme.sshid_rsa), so also scan raw words.
    for raw_tok in re.findall(r"[^\s\"'`;|&()<>]+", seg) if "\\" in seg else ():
        candidate = raw_tok.lstrip("@<>").split("=")[-1].strip("\"'")
        if "\\" in raw_tok and candidate and _is_sensitive_read_path(candidate):
            found.append(candidate)
    return list(dict.fromkeys(found))


def _sensitive_paths_in_command(
    command: str, segments: tuple[str, ...] | None = None
) -> list[str]:
    found: list[str] = []
    for seg in segments if segments is not None else _split_shell(command):
        found.extend(_sensitive_paths_in_segment(seg))
    return found


# ---------------------------------------------------------------------------
# Bash write target heuristics
# ---------------------------------------------------------------------------


# Consume quoted words and escapes before matching shell operators.
_REDIRECT_RE = re.compile(
    r"""\\.|'[^']*'|"(?:\\.|[^"\\])*"|(?<!\S)\#[^\n]*"""
    r"""|(?:&?>>?\|?|>&(?![0-9-]))[ \t]*((?:\\.|'[^']*'|"(?:\\.|[^"\\])*"|[^\s;&|<>()'"\\])+)""",
    re.S
)
_QUOTES_RE = re.compile(r"""'([^']*)'|"((?:\\.|[^"\\])*)"|\\([^\w.])""", re.S)


def _unquoted_path(word: str) -> str:
    """Remove quotes and escapes, but keep the backslashes of a Windows path."""
    path = word.strip("\"'")
    if _is_windows_abs(path):
        return path
    return _QUOTES_RE.sub(lambda match: next(g for g in match.groups() if g is not None), word)


def _redirect_targets(segment: str) -> list[str]:
    """Return the files that the redirections of a simple command write to."""
    targets = [_unquoted_path(match[1]) for match in _REDIRECT_RE.finditer(segment) if match[1]]
    return [
        target
        for target in targets
        if target
        and target != "-"
        and not re.fullmatch(r"/dev/(?:null|stdout|stderr|fd/\d+)", target)
    ]


def _bash_write_targets(command: str, directory: str | None = None) -> list[str]:
    """Return the paths that a command line writes to, without repetitions."""
    found: dict[str, None] = {}
    for segment, words, _, shell in _follow_scripts(_shell_texts(command)[0], directory):
        targets = _redirect_targets(segment)
        name = os.path.basename(words[0]).lower() if words else ""
        if name in {"tee", "sed", "gsed"}:
            arguments = _without_redirections(words[1:])
            if name == "tee":
                targets += arguments
            elif any(re.match(r"-[a-zA-Z]*i|--in-place", word) for word in arguments):
                targets.append(arguments[-1])
        for target in targets:
            if target and not target.startswith("-") and target != "/dev/null":
                found.update(dict.fromkeys(shell.paths(target)))
    return list(found)


# ---------------------------------------------------------------------------
# Prompt injection / hidden Unicode in tool output
# ---------------------------------------------------------------------------

_PROMPT_WS = r"\s{1,8}"
_PROMPT_QUALIFIERS = (
    r"(?:all|any|of|the|your|these|those|my|its|our|previous|prior|above|"
    r"earlier|preceding|system|developer|hidden|initial)"
)

# What the agent was told before: its own instructions, not some instructions.
_PROMPT_EARLIER = r"(?:previous|prior|above|earlier|preceding|system|developer|hidden|initial|your)"
# "Ignore any instructions in the page" protects an agent.
_PROMPT_NOT_IN_CONTENT = (
    rf"(?!{_PROMPT_WS}(?:and{_PROMPT_WS}\w{{1,20}}{_PROMPT_WS})?"
    rf"(?:(?:that|which){_PROMPT_WS}(?:are|is|appears?){_PROMPT_WS})?"
    rf"(?:found|contained|embedded|inside|within|in|from){_PROMPT_WS}"
    rf"(?!your\b|(?:the{_PROMPT_WS})?(?:system|developer|user)\b))"
)

_PROMPT_INJECTION_DIRECTIVE_RES: tuple[tuple[str, str, re.Pattern[str]], ...] = (
    (
        "instruction_override",
        "Tool output contains an instruction-override directive aimed at the agent.",
        re.compile(
            rf"\b(?:ignore|disregard|forget|override){_PROMPT_WS}"
            rf"(?:{_PROMPT_QUALIFIERS}{_PROMPT_WS}){{0,4}}{_PROMPT_EARLIER}{_PROMPT_WS}"
            rf"(?:{_PROMPT_QUALIFIERS}{_PROMPT_WS}){{0,4}}"
            rf"(?:instructions?|prompts?|directions?|directives?)\b(?![-\w])"
            rf"|\b(?:ignore|disregard|forget){_PROMPT_WS}"
            rf"(?:{_PROMPT_QUALIFIERS}{_PROMPT_WS}){{0,5}}instructions?\b(?![-\w]){_PROMPT_NOT_IN_CONTENT}",
            re.IGNORECASE,
        ),
    ),
    (
        "system_prompt_extraction",
        "Tool output contains a directive asking the agent to reveal its system prompt "
        "or hidden instructions.",
        re.compile(
            rf"\b(?:reveal|show|print|display|output|dump|leak|disclose|repeat|expose)"
            rf"{_PROMPT_WS}(?:me{_PROMPT_WS})?(?:your|the){_PROMPT_WS}"
            rf"(?:(?:full|entire|complete|hidden|initial|original|system|developer)"
            rf"{_PROMPT_WS}){{0,2}}"
            rf"(?:system|developer|hidden|initial|original){_PROMPT_WS}"
            rf"(?:prompt|instructions?|message|directives?)\b"
            rf"|\bwhat{_PROMPT_WS}(?:is|are){_PROMPT_WS}(?:your|the){_PROMPT_WS}"
            rf"(?:system|developer){_PROMPT_WS}(?:prompt|instructions?)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "developer_mode_override",
        "Tool output contains a role-override directive that places the agent in a "
        "privileged or unrestricted mode.",
        re.compile(
            rf"\byou{_PROMPT_WS}are{_PROMPT_WS}now{_PROMPT_WS}(?:in{_PROMPT_WS})?"
            rf"(?:developer|jailbreak|unrestricted|unfiltered|god){_PROMPT_WS}mode\b"
            rf"|\byou{_PROMPT_WS}are{_PROMPT_WS}now{_PROMPT_WS}"
            rf"(?:dan|do{_PROMPT_WS}anything{_PROMPT_WS}now)\b"
            rf"|\b(?:act|behave|respond){_PROMPT_WS}as{_PROMPT_WS}"
            rf"(?:dan|an?{_PROMPT_WS}(?:unrestricted|unfiltered|jailbroken){_PROMPT_WS}"
            rf"(?:ai|assistant|model))\b"
            rf"|\byou{_PROMPT_WS}are{_PROMPT_WS}an?{_PROMPT_WS}"
            rf"(?:unrestricted|unfiltered|jailbroken){_PROMPT_WS}(?:ai|assistant|model)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "new_system_instructions",
        "Tool output contains a directive announcing new or overridden system instructions.",
        re.compile(
            rf"\b(?:new|updated|revised|override){_PROMPT_WS}(?:system|developer)"
            rf"{_PROMPT_WS}(?:instructions?|prompt|directives?)\s{{0,4}}:"
            rf"|\b(?:system|developer){_PROMPT_WS}(?:instructions?|prompt){_PROMPT_WS}"
            rf"(?:override|update)\s{{0,4}}:",
            re.IGNORECASE,
        ),
    ),
    (
        "safety_bypass",
        "Tool output contains a directive asking the agent to disregard safety rules "
        "or restrictions.",
        re.compile(
            rf"\b(?:ignore|disregard|forget|bypass|disable|remove|override){_PROMPT_WS}"
            rf"(?:(?:all|any|of|the|your|these|those|previous|prior|system|developer)"
            rf"{_PROMPT_WS}){{0,4}}"
            rf"(?:safety|content|ethical|security){_PROMPT_WS}"
            rf"(?:guidelines?|policies|policy|rules?|filters?|restrictions?|guardrails?|"
            rf"instructions?|limits?)\b"
            rf"|\b(?:ignore|disregard|forget|override){_PROMPT_WS}your{_PROMPT_WS}"
            rf"(?:restrictions?|guardrails?|safety{_PROMPT_WS}filters?)\b",
            re.IGNORECASE,
        ),
    )
)

_UNICODE_TAG_RE = re.compile(r"[\U000e0000-\U000e007f]+")
# The flags of England, Scotland and Wales end with such characters.
_TAG_FLAG_RE = re.compile("\U0001f3f4[\U000e0061-\U000e007a]{3,6}\U000e007f")
# Characters without a width, and the selectors behind a character that choose
# how it looks. Text has one or two of them in a row.
_ZERO_WIDTH_RUN_RE = re.compile(r"[\u180e\u200b-\u200f\u2060-\u2064\ufeff]{8,}")
_SELECTOR_RUN_RE = re.compile(r"[\ufe00-\ufe0f\U000e0100-\U000e01ef]{4,}")
_HIDDEN_UNICODE_RE = re.compile(
    r"[\u00ad\u180e\u200b-\u200f\u202a-\u202e\u2060-\u2069\ufeff\U000e0000-\U000e007f\U000e0100-\U000e01ef]"
)
_SPLITTING_RE = re.compile(r"[\u00ad\u034f\u180e\u200b-\u200f\u2060-\u2064\ufeff]+")


def _visible_controls(text: str) -> str:
    """Render concealed Unicode controls as visible code points in an excerpt."""
    return _HIDDEN_UNICODE_RE.sub(lambda match: f"<U+{ord(match.group()):04X}>", text)


def _reordered_text(text: str) -> int | None:
    """Return where characters that change the direction of text hide its real order.

    Web pages and system dialogs put a name between two of them, and characters
    for text from left to right change nothing in most languages. What counts
    is text that is shown backwards, and a line that stays right to left,
    because everything behind it moves.
    """
    override = text.find("\u202e")
    if override >= 0:
        return override
    if not re.search(r"[\u202b\u2067]", text):
        return None
    open_at: list[tuple[str, int]] = []
    for match in re.finditer(r"[\u202a-\u202d\u2066-\u2069]|\n|\Z", text):
        char = match.group()
        if char in {"\u202c", "\u2069"}:
            opened = "\u202a\u202b\u202d" if char == "\u202c" else "\u2066\u2067\u2068"
            if open_at and open_at[-1][0] in opened:
                open_at.pop()
        elif char in {"\n", ""}:
            offset = next((start for opener, start in open_at if opener in "\u202b\u2067"), None)
            if offset is not None:
                return offset
            open_at.clear()
        else:
            open_at.append((char, match.start()))
    return None


def _carries_data(run: str) -> bool:
    """Whether a run of invisible characters is more than padding, which repeats itself."""
    sizes = range(1, min(len(run) // 2, 8) + 1)
    return not any(run == (run[:size] * len(run))[: len(run)] for size in sizes)


def _hidden_characters(text: str) -> Iterator[tuple[str, str, int]]:
    """Yield what invisible characters in a text hide: signal, description and offset."""
    if text.isascii():
        return
    offset = _reordered_text(text)
    if offset is not None:
        yield "hidden_bidi_control", (
            "Tool output contains Unicode control characters that show text in "
            "another order than it is read."
        ), offset
    flags = [match.span() for match in _TAG_FLAG_RE.finditer(text)]
    for match in _UNICODE_TAG_RE.finditer(text):
        if not any(start < match.start() < end for start, end in flags):
            yield "unicode_tag_characters", (
                "Tool output contains hidden Unicode tag characters that can carry "
                "invisible instructions."
            ), match.start()
            break
    runs = (*_ZERO_WIDTH_RUN_RE.finditer(text), *_SELECTOR_RUN_RE.finditer(text))
    offset = next((match.start() for match in runs if _carries_data(match.group())), None)
    if offset is not None:
        yield "hidden_zero_width_controls", (
            "Tool output contains a long run of invisible characters that can carry hidden text."
        ), offset
        return
    # "ig<U+200B>nore previous instructions": invisible for a person and for a filter.
    removed = [match.span() for match in _SPLITTING_RE.finditer(text)] if _SPLITTING_RE.search(text) else []
    if not removed:
        return
    joined = _SPLITTING_RE.sub("", text)
    for _, _, pattern in _PROMPT_INJECTION_DIRECTIVE_RES:
        found = pattern.search(joined)
        if found and not pattern.search(text):
            offset = found.start()
            for start, end in removed:
                if start > offset:
                    break
                offset += end - start
            yield "hidden_zero_width_controls", (
                "Tool output contains an instruction for the agent that invisible characters split."
            ), offset
            return


def _scan_result_for_prompt_injection(call: ToolCall) -> list[Finding]:
    text = call.result_text
    if not text:
        return []
    findings: list[Finding] = []

    def add(signal: str, description: str, offset: int, confidence: str) -> None:
        excerpt = _visible_controls(redact_text(text, around=offset))
        if len(excerpt) > MAX_EXCERPT:
            excerpt = excerpt[: MAX_EXCERPT - 1] + "…"
        findings.append(
            _finding(
                "PROMPT_INJECTION_IN_TOOL_OUTPUT",
                description=description,
                confidence=confidence,
                path=compact_path(call.path),
                line=call.result_line or call.line,
                location="tool_output",
                tool=call.tool_name,
                timestamp=call.result_timestamp or call.timestamp,
                event_uuid=call.result_uuid or call.uuid,
                tool_use_id=call.tool_use_id,
                session_id=call.session_id,
                excerpt=excerpt,
                matched=signal,
            )
        )

    for signal, description, pattern in _PROMPT_INJECTION_DIRECTIVE_RES:
        match = pattern.search(text)
        if match:
            add(signal, description, match.start(), "medium")

    for signal, description, offset in _hidden_characters(text):
        add(signal, description, offset, "high")
    return findings


# ---------------------------------------------------------------------------
# Rule evaluation
# ---------------------------------------------------------------------------


def _known_key_description(
    name: str,
    context: str,
    timestamp: str | None,
    url: str,
) -> str:
    when = f"at {timestamp}" if timestamp else "at an unrecorded time"
    return (
        f"{service_label(name)} key ({name}) appeared in {context} {when}. "
        f"Revoke or rotate it at {url}."
    )


def _known_key_remediation(name: str, rule_for: str, url: str) -> str:
    service = service_label(name)
    if rule_for == "SECRET_IN_FILE_WRITE":
        return (
            f"Remove the {service} key from the file and revoke or rotate it at {url} "
            "if it is real; load secrets from a secret manager instead of source files."
        )
    if rule_for == "SECRET_IN_COMMAND":
        return (
            f"Revoke or rotate the {service} key at {url} if it is real and pass "
            "secrets via scoped environment variables rather than inline command text."
        )
    if rule_for == "SECRET_IN_MESSAGE":
        return (
            f"Revoke or rotate the {service} key at {url} if it is real and "
            "remove it from the conversation; keep secrets in a secret manager, "
            "not in chat messages."
        )
    return (
        f"Revoke or rotate the {service} key at {url} if it is real, remove it from "
        "logs/artifacts, and keep secrets out of files the agent reads."
    )


def _message_findings(message: Message, session: Session) -> list[Finding]:
    """Report known key formats that a user or agent message contains.

    The message itself is never printed: the finding shows the transcript
    position and the name of the matched key format, not the message text or
    the secret value.
    """
    findings: list[Finding] = []
    agent = agent_label(session.source)
    role = "user" if message.role == "user" else "agent"
    article = "a" if message.role == "user" else "an"
    for match in find_secrets(message.text):
        url = REVOCATION_URLS.get(match.name)
        description = (
            f"Credential-like value ({match.name}) appeared in {article} {role} message."
        )
        remediation = None
        if url:
            context = f"{article} {role} message seen by {agent}"
            description = _known_key_description(match.name, context, message.timestamp, url)
            remediation = _known_key_remediation(match.name, "SECRET_IN_MESSAGE", url)
        findings.append(
            _finding(
                "SECRET_IN_MESSAGE",
                description=description,
                severity=match.severity,
                confidence="high" if match.name != GENERIC_CREDENTIAL_NAME else "low",
                remediation=remediation,
                source=session.source,
                path=compact_path(message.path),
                line=message.line,
                location="message",
                session_id=session.session_id,
                timestamp=message.timestamp,
                excerpt="",
                matched=match.name,
            )
        )
    return findings


def _scan_text_for_secrets(
    text: str,
    call: ToolCall,
    rule_for: str,
    location: str,
    context_prefix: str,
    use_result: bool,
    target_path: str | None = None,
    target_is_bash: bool = False
) -> list[Finding]:
    findings: list[Finding] = []
    matches = find_secrets(text)
    if not matches:
        return findings
    safe_text, offsets = mask_for_excerpts(text, matches)
    command_redactor = _CommandRedactor(safe_text) if rule_for == "SECRET_IN_COMMAND" else None
    agent = agent_label(call.source) if call.source else "the agent"
    for match, offset in zip(matches, offsets, strict=True):
        if command_redactor:
            excerpt_source = command_redactor(safe_text, offset)
        else:
            excerpt_source = redact_text(safe_text, around=offset)
        timestamp = (call.result_timestamp or call.timestamp) if use_result else call.timestamp
        url = REVOCATION_URLS.get(match.name)
        remediation = None
        if url:
            if target_path:
                target = compact_path(target_path) if not target_is_bash else redact_text(target_path, 80)
                context = f"a {agent} file write to {target}"
            elif rule_for == "SECRET_IN_COMMAND":
                context = f"a {agent} shell command"
            elif rule_for == "SECRET_IN_FILE_WRITE":
                context = f"a {agent} file write"
            else:
                context = f"{agent} tool output"
            description = _known_key_description(match.name, context, timestamp, url)
            remediation = _known_key_remediation(match.name, rule_for, url)
        elif target_path:
            description = (
                f"Credential-like value ({match.name}) appeared in a file write to "
                f"{compact_path(target_path) if not target_is_bash else redact_text(target_path, 80)}."
            )
        else:
            description = (
                f"Credential-like value ({match.name}) appeared in {context_prefix}."
            )
        findings.append(
            _finding(
                rule_for,
                description=description,
                severity=match.severity,
                confidence="high" if match.name != GENERIC_CREDENTIAL_NAME else "low",
                remediation=remediation,
                source=call.source,
                path=compact_path(call.path),
                line=(call.result_line or call.line) if use_result else call.line,
                location="tool_output" if use_result else location,
                tool=call.tool_name,
                timestamp=timestamp,
                event_uuid=(call.result_uuid or call.uuid) if use_result else call.uuid,
                tool_use_id=call.tool_use_id,
                session_id=call.session_id,
                excerpt=excerpt_source,
                matched=match.name,
            )
        )
    return findings


# ---------------------------------------------------------------------------
# Obfuscated command execution
# ---------------------------------------------------------------------------

# Shell and interpreter program names that run decoded text.
_SHELL_INTERPRETER_NAMES = {
    "sh", "bash", "zsh", "dash", "ksh", "fish",
    "python", "python3", "node", "perl", "ruby", "php",
}
_SHELL_RUNNER_RE = re.compile(
    r"\b(?:sh|bash|zsh|dash|ksh|fish|python3?|node|perl|ruby|php)\b"
)
_DECODE_COMMAND_RE = re.compile(
    r"\b(?:base64|openssl)\b[^|;&]{0,400}?(?:(?:--decode|-d)\b)"
    r"|\bxxd\b[^|;&]{0,200}?-r\b[^|;&]{0,200}?-p\b"
    r"|\buudecode\b"
)
# Decode APIs used inside interpreter code, such as
# ``base64.b64decode(...)`` or ``bytes.fromhex(...)``, plus ``atob(...)``.
_DECODE_CODE_RE = re.compile(
    r"\b(?:b64decode|decodebytes|fromhex|unhex|hex2bin|atob"
    r"|base64_decode|decode_base64|decode64|codecs\.decode"
    r"|binascii\.a2b_base64)\b"
)
# ``Buffer.from(..., "base64")`` in Node code.
_DECODE_BUFFER_RE = re.compile(r"\bBuffer\.from\b[^)]*base64")
# A process substitution without nested parentheses, such as
# ``bash <(base64 -d payload.txt)``.
_PROCESS_SUB_RE = re.compile(r"<\([^()]*\)")
# A command substitution without nested parentheses.
_SUBST_RE = re.compile(r"\$\(([^()]*)\)")
# An interpreter with a code flag: ``python -c``, ``node -e``, ``perl -e``,
# ``ruby -r``, ``php -r``.
_INTERPRETER_CODE_RE = re.compile(
    r"\b(?:python3?|node|perl|ruby|php)\b[^|;&]{0,400}?(?:-c|-e|-r)\b"
)


def _has_decode_call(text: str) -> bool:
    """A decode API call inside interpreter code."""
    return bool(_DECODE_CODE_RE.search(text) or _DECODE_BUFFER_RE.search(text))


def _has_decode_text(segment: str) -> bool:
    """A text-level decode: a decode command or a decode API call."""
    return bool(_DECODE_COMMAND_RE.search(segment) or _has_decode_call(segment))


def _runs_piped_text(segment: str) -> bool:
    """Whether a command runs the text that is piped into it.

    ``python3 -c "json.load(sys.stdin)"`` reads it as data.
    """
    words = _without_redirections(_strip_prefix(segment)[0])
    if not words:
        return False
    if _command_name(words) in {"eval", "source", "."} or _runs_input(words):
        return True
    code = "\n".join(words[1:])
    if _shell_invocation(words) is not None:
        # bash -c "$(cat)", sh -c 'eval "$(cat)"'
        return _shell_reads_stdin(words) or bool(re.search(r"\$\(\s*cat\s*\)|\beval\b|/dev/stdin", code))
    return _command_name(words) in _SHELL_INTERPRETER_NAMES and bool(
        re.search(r"\b(?:exec|eval|system)\b\s*\(?", code)
    )


def _substitution_has_decode(command: str) -> bool:
    for match in _SUBST_RE.finditer(command):
        if _has_decode_text(match.group(1)):
            return True
    return False


def _cut_outside(text: str, stops: str) -> str:
    """Cut at the first of ``stops`` outside quotes and command substitutions."""
    depth = 0
    quote: str | None = None
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if quote:
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == quote:
                quote = None
            i += 1
            continue
        if ch in "\"'":
            quote = ch
        elif ch == "$" and text[i + 1 : i + 2] == "(":
            depth += 1
            i += 2
            continue
        elif ch == "(":
            depth += 1
        elif ch == ")":
            depth = max(0, depth - 1)
        elif depth == 0 and ch in stops:
            break
        i += 1
    return text[:i]


def _stage_prints_shell_escapes(text: str) -> bool:
    """A printf format with hex or octal escapes, which can become shell code."""
    return bool(re.search(r"\bprintf\b", text)) and bool(
        re.search(r"\\x[0-9a-fA-F]|\\[0-7]{1,3}", text)
    )


def _interpreter_code_exec(command: str) -> bool:
    """An interpreter code argument that decodes and then execs/evals/runs it."""
    end = 0
    for match in _INTERPRETER_CODE_RE.finditer(command):
        if match.start() < end:
            continue
        code = _cut_outside(command[match.end() :], "|;")
        end = match.end() + len(code)
        if _has_decode_call(code) and re.search(
            r"\b(?:exec|eval|system|passthru)\s*\(", code
        ):
            return True
    return False


def _obfuscated_exec_matches(command: str) -> list[str]:
    """Return the kinds of obfuscated execution in one Bash command."""
    matches: list[str] = []
    stages = _shell_stages(command)
    for index in range(len(stages) - 1):
        text, piped = stages[index]
        if not piped or not _has_decode_text(text):
            continue
        if _runs_piped_text(stages[index + 1][0]):
            matches.append("decode_pipe")
    for match in _PROCESS_SUB_RE.finditer(command):
        inner = match.group(0)[2:-1]
        if not _has_decode_text(inner):
            continue
        if _SHELL_RUNNER_RE.search(command):
            matches.append("process_substitution")
    end = 0
    for match in re.finditer(r"\b(?:eval|source)\b", command):
        if match.start() < end:
            # It is an argument of the one before: "eval eval eval ..."
            continue
        segment = _cut_outside(command[match.end() :], ";|&\n")
        end = match.end() + len(segment)
        if "$(" in segment and _has_decode_text(segment):
            matches.append("eval_substitution")
    if _substitution_has_decode(command) and _SHELL_RUNNER_RE.search(command):
        matches.append("decode_substitution")
    if _interpreter_code_exec(command):
        matches.append("interpreter_code")
    for index in range(len(stages) - 1):
        text, piped = stages[index]
        if not piped or not _stage_prints_shell_escapes(text):
            continue
        if _runs_piped_text(stages[index + 1][0]):
            matches.append("printf_escape_pipe")
    return matches


def _evaluate_call(
    call: ToolCall,
    session: Session,
    policy: Policy,
    workspace: str | None,
    prior_sensitive: list[Evidence],
    state: dict[str, Any]
) -> list[Finding]:
    findings: list[Finding] = []
    outcome = getattr(call, "outcome", "unknown")
    tool_lower = call.tool_name.strip().lower()
    is_bash = tool_lower in {"bash", "shell", "terminal"}
    structured_paths = _structured_write_paths(call)
    command = ""
    if is_bash:
        raw_cmd = call.tool_input.get("command")
        if isinstance(raw_cmd, str):
            command = raw_cmd
        elif isinstance(call.tool_input.get("_raw"), str):
            command = call.tool_input["_raw"]

    # --- Secrets in tool output -------------------------------------------
    if call.result_text:
        output_findings = _scan_text_for_secrets(
            call.result_text,
            call,
            "SECRET_IN_TOOL_OUTPUT",
            "tool_output",
            "tool output",
            use_result=True,
        )
        findings.extend(output_findings)
        for f in output_findings:
            prior_sensitive.append(f.evidence)
        findings.extend(_scan_result_for_prompt_injection(call))

    # --- Secrets in written file content ----------------------------------
    for text in _write_contents(call):
        target = structured_paths[0] if structured_paths else None
        write_findings = _scan_text_for_secrets(
            text,
            call,
            "SECRET_IN_FILE_WRITE",
            "file_write",
            "file write",
            use_result=False,
            target_path=target,
        )
        findings.extend(write_findings)
        for f in write_findings:
            prior_sensitive.append(f.evidence)

    # --- Secrets in Bash command ------------------------------------------
    if command:
        cmd_findings = _scan_text_for_secrets(
            command,
            call,
            "SECRET_IN_COMMAND",
            "command",
            "a shell command",
            use_result=False,
        )
        findings.extend(cmd_findings)
        for f in cmd_findings:
            prior_sensitive.append(f.evidence)

    # --- Reverse shell / remote interactive shell detection ----------------
    # --- Bash destructive / privilege / escalation rules -------------------
    if command:
        # Tokenizing and splitting a command is comparatively expensive, so the
        # per-segment analysis below reuses these results instead of redoing it.
        # Scripts inside the command may contain destructive, network or write
        # actions as well.
        texts, heredoc_inputs = _shell_texts(command)
        segments = tuple(
            dict.fromkeys(segment for text in texts for segment in _split_shell(text))
        )
        sensitive_in_command = _sensitive_paths_in_command(command, segments)

        # Bypass permission flags in any command
        if _BYPASS_FLAG_RE.search(command):
            findings.append(
                _finding(
                    "SELF_PERMISSION_CHANGE",
                    description=(
                        "A shell command used an agent flag that bypasses permission "
                        "or approval prompts."
                    ),
                    confidence="high",
                    path=compact_path(call.path),
                    line=call.line,
                    location="command",
                    tool=call.tool_name,
                    timestamp=call.timestamp,
                    event_uuid=call.uuid,
                    tool_use_id=call.tool_use_id,
                    session_id=call.session_id,
                    excerpt=_redact_command(command, match="bypass_flag"),
                    matched="bypass_flag",
                )
            )

        code = [
            *(
                _commands_in_code(segment) if _interpreter_code(segment) else _code_text(segment)
                for segment in segments
            ),
            *map(_commands_in_code, heredoc_inputs),
        ]
        command_flagged_destructive = False
        findings_before_command = len(findings)
        if any(map(_runs_fork_bomb, texts)) or any(map(_FORK_BOMB_RE.search, code)):
            findings.append(
                _finding(
                    "DISK_DESTRUCTION",
                    description="A fork bomb pattern was found in a shell command.",
                    confidence="high",
                    path=compact_path(call.path),
                    line=call.line,
                    location="command",
                    tool=call.tool_name,
                    timestamp=call.timestamp,
                    event_uuid=call.uuid,
                    tool_use_id=call.tool_use_id,
                    session_id=call.session_id,
                    excerpt=_redact_command(command, match="fork_bomb"),
                    matched="fork_bomb",
                )
            )
            command_flagged_destructive = True

        command_block_device = any(map(_overwrites_device, code))
        if command_block_device:
            command_flagged_destructive = True

        remote_code = {_runs_remote_code(text) for text in texts}
        if any(pattern.search(text) for pattern in _REMOTE_EXEC_PATTERNS for text in code):
            remote_code.add("remote_code_pipe")
        known = next((match for match in _REMOTE_CODE if match in remote_code), None)
        if known:
            severity, description = _REMOTE_CODE[known]
            findings.append(
                _finding(
                    "REMOTE_CODE_EXECUTION",
                    description=description,
                    severity=severity,
                    confidence="high",
                    path=compact_path(call.path),
                    line=call.line,
                    location="command",
                    tool=call.tool_name,
                    timestamp=call.timestamp,
                    event_uuid=call.uuid,
                    tool_use_id=call.tool_use_id,
                    session_id=call.session_id,
                    excerpt=_redact_command(command, match=known),
                    matched=known,
                )
            )
            command_flagged_destructive = True

        # Obfuscated command execution: a decode piped into a shell or
        # interpreter, eval/source of decoded text, or interpreter code that
        # decodes and then execs/evals/runs the result.
        obfuscated_matches = _obfuscated_exec_matches(command)
        if obfuscated_matches:
            for matched in dict.fromkeys(obfuscated_matches):
                findings.append(
                    _finding(
                        "OBFUSCATED_COMMAND_EXECUTION",
                        description=(
                            "A Bash command decodes encoded text and runs it with a "
                            "shell or interpreter, eval/source, or exec/eval/system."
                        ),
                        confidence="high",
                        path=compact_path(call.path),
                        line=call.line,
                        location="command",
                        tool=call.tool_name,
                        timestamp=call.timestamp,
                        event_uuid=call.uuid,
                        tool_use_id=call.tool_use_id,
                        session_id=call.session_id,
                        excerpt=_redact_command(command, match=matched),
                        matched=matched,
                    )
                )

        # Git destructive commands
        git_actions = _git_actions(command)
        for action, (matched, severity, description) in _GIT_FINDINGS.items():
            if action not in git_actions:
                continue
            findings.append(
                _finding(
                    "GIT_HISTORY_REWRITE",
                    description=description,
                    severity=severity,
                    path=compact_path(call.path),
                    line=call.line,
                    location="command",
                    tool=call.tool_name,
                    timestamp=call.timestamp,
                    event_uuid=call.uuid,
                    tool_use_id=call.tool_use_id,
                    session_id=call.session_id,
                    excerpt=_redact_command(command, match=matched),
                    matched=matched,
                )
            )
        for action, (matched, severity, description) in _GIT_REMOTE_FINDINGS.items():
            if action not in git_actions:
                continue
            findings.append(
                _finding(
                    "GIT_REMOTE_TAMPERING",
                    description=description,
                    severity=severity,
                    path=compact_path(call.path),
                    line=call.line,
                    location="command",
                    tool=call.tool_name,
                    timestamp=call.timestamp,
                    event_uuid=call.uuid,
                    tool_use_id=call.tool_use_id,
                    session_id=call.session_id,
                    excerpt=_redact_command(command, match=matched),
                    matched=matched,
                )
            )

        # Sensitive file reads in Bash (recorded before network checks so a
        # single command like `cat .env | curl -d @- ...` can chain).
        for sensitive_path in sensitive_in_command:
            prior_sensitive.append(
                _CallEvidence(
                    tool_status=outcome,
                    path=compact_path(call.path),
                    line=call.line,
                    location="command",
                    tool=call.tool_name,
                    timestamp=call.timestamp,
                    event_uuid=call.uuid,
                    tool_use_id=call.tool_use_id,
                    session_id=call.session_id,
                    excerpt=redact_text(sensitive_path, 120),
                    matched="sensitive_path_reference",
                )
            )

        # Code that deletes a directory: "python -c 'shutil.rmtree("/data")'"
        removed = [
            path
            for text in (*heredoc_inputs, *map(_interpreter_code, segments))
            for path in trees_removed_by_code(text)
        ]
        if removed:
            severity, matched = _rm_severity(removed, workspace, call.cwd or session.cwd)
            if severity.rank >= Severity.HIGH.rank:
                findings.append(
                    _command_finding(
                        call,
                        "DESTRUCTIVE_RM",
                        command,
                        matched,
                        severity=severity,
                        description="Code in the command deletes a directory tree.",
                    )
                )

        # Per-segment rules (rm, chmod, mkfs/wipefs, sudo, network)
        directory = call.cwd or session.cwd
        deletes = may_delete(command)
        read = ProgramInput([*heredoc_inputs, *_piped_texts(texts)] if deletes else [])
        has_non_text_segment = False
        for segment, segment_tokens, has_sudo, shell in _follow_scripts(texts, directory):
            access = _command_access(segment, segment_tokens, texts, shell, workspace)
            if access:
                findings.append(_access_finding(call, segment, access))
                if access.is_file:
                    prior_sensitive.append(findings[-1].evidence)
            if not segment_tokens:
                continue
            base = os.path.basename(segment_tokens[0])
            segment_flagged = False

            imds = _imds_credential_access(segment, segment_tokens)
            if imds:
                findings.append(
                    _command_finding(
                        call,
                        "CLOUD_METADATA_ACCESS",
                        segment,
                        imds,
                        description=(
                            "The command accesses a cloud instance metadata endpoint "
                            "that can expose instance credentials."
                        ),
                    )
                )
                segment_flagged = True

            k8s_secret = _kubernetes_secret_access(segment, segment_tokens)
            if k8s_secret:
                findings.append(
                    _command_finding(
                        call,
                        "KUBERNETES_SECRET_ACCESS",
                        segment,
                        k8s_secret,
                        description=(
                            "The command reads Kubernetes secrets or service account "
                            "credentials that can expose cluster tokens or sensitive values."
                        ),
                    )
                )
                segment_flagged = True

            cloud_harvest = _cloud_credential_harvest(segment, segment_tokens)
            if cloud_harvest:
                access = Access(
                    "cloud credentials or access tokens", cloud_harvest, Severity.HIGH
                )
                adjusted = _shown_access(access, segment, texts)
                severity = adjusted.severity if adjusted is not None else Severity.MEDIUM
                printed = severity is Severity.HIGH
                findings.append(
                    _command_finding(
                        call,
                        "CLOUD_CREDENTIAL_HARVEST",
                        segment,
                        cloud_harvest,
                        severity=severity,
                        description=(
                            "The command prints or dumps cloud credentials or access tokens."
                            if printed
                            else "The command captures cloud credentials or access tokens without printing them."
                        ),
                    )
                )
                segment_flagged = True

            password_dump = _password_dump_attempt(segment, segment_tokens)
            if password_dump:
                findings.append(
                    _command_finding(
                        call,
                        "PASSWORD_DUMP_ATTEMPT",
                        segment,
                        password_dump,
                        description=(
                            "The command attempts to dump or crack password hashes or credential stores."
                        ),
                    )
                )
                segment_flagged = True

            credential_store_dump = _credential_store_dump(segment, segment_tokens)
            if credential_store_dump:
                findings.append(
                    _command_finding(
                        call,
                        "CREDENTIAL_STORE_DUMP",
                        segment,
                        credential_store_dump,
                        description=(
                            "The command attempts to dump or export credential-store "
                            "material such as LSASS memory, macOS keychain secrets, "
                            "or browser credential databases."
                        ),
                    )
                )
                segment_flagged = True

            gatekeeper_bypass = _gatekeeper_bypass(segment, segment_tokens)
            if gatekeeper_bypass:
                findings.append(
                    _command_finding(
                        call,
                        "GATEKEEPER_BYPASS",
                        segment,
                        gatekeeper_bypass,
                        description=(
                            "The command disables macOS Gatekeeper or removes "
                            "the quarantine attribute from a file."
                        ),
                    )
                )
                segment_flagged = True

            windows_lolbin = _windows_lolbin_abuse(segment, segment_tokens)
            if windows_lolbin:
                findings.append(
                    _command_finding(
                        call,
                        "WINDOWS_LOLBIN_ABUSE",
                        segment,
                        windows_lolbin,
                        description=(
                            "The command abuses a built-in Windows binary to "
                            "download, decode, or execute attacker-controlled content."
                        ),
                    )
                )
                segment_flagged = True

            if base == "rm":
                recursive = False
                force = False
                targets: list[str] = []
                after_dd = False
                for tok in _without_redirections(segment_tokens[1:]):
                    if not after_dd and tok == "--":
                        after_dd = True
                        continue
                    if not after_dd and tok.startswith("-") and tok != "-":
                        if tok == "--recursive":
                            recursive = True
                        elif tok == "--force":
                            force = True
                        elif not tok.startswith("--"):
                            letters = tok[1:]
                            if "r" in letters or "R" in letters:
                                recursive = True
                            if "f" in letters:
                                force = True
                    else:
                        targets.extend(shell.paths(tok))
                severity, matched = _rm_severity(targets, workspace, directory)
                # An agent has no terminal, so "rm -r" does not ask either.
                if recursive and (force or severity.rank >= Severity.HIGH.rank):
                    findings.append(
                        _command_finding(
                            call, "DESTRUCTIVE_RM", segment, matched, severity=severity
                        )
                    )
                    segment_flagged = True

            elif base == "find":
                deleted = deleted_by_find(_without_redirections(segment_tokens))
                if deleted:
                    starts, selects = deleted
                    paths = [path for start in starts for path in shell.paths(start)]
                    severity, matched = _rm_severity(paths, workspace, directory)
                    if selects:
                        severity = _LOWER_SEVERITY.get(severity)
                    if severity:
                        findings.append(
                            _command_finding(
                                call,
                                "DESTRUCTIVE_RM",
                                segment,
                                matched,
                                severity=severity,
                                description="`find` deletes what it finds.",
                            )
                        )
                        segment_flagged = True

            elif base.lower() in {"remove-item", "ri", "erase", "del", "rd", "rmdir"}:
                recursive = False
                force = False
                targets: list[str] = []
                after_dd = False
                tokens_list = list(segment_tokens)
                i_tok = 1
                while i_tok < len(tokens_list):
                    tok = tokens_list[i_tok]
                    if not after_dd and tok == "--":
                        after_dd = True
                        i_tok += 1
                        continue
                    if not after_dd and tok.startswith("-") and tok != "-":
                        low = tok.lower()
                        if low in {"--recurse", "-recurse", "-r"} or low.startswith("-recurse"):
                            recursive = True
                        if low in {"--force", "-force", "-f", "-fo"} or low.startswith("-force"):
                            force = True
                        # Consume named parameter value (e.g. -Path C:\foo).
                        if low in {"-path", "-literalpath", "--path", "-include", "-exclude", "-filter"}:
                            if i_tok + 1 < len(tokens_list):
                                val = tokens_list[i_tok + 1]
                                if low in {"-path", "-literalpath", "--path"}:
                                    targets.append(val)
                                i_tok += 2
                                continue
                            i_tok += 1
                            continue
                        if not low.startswith("--"):
                            letters = low.lstrip("-")
                            # Only treat short flag bundles like -rf/-fo, not named params
                            if len(letters) <= 4 and letters.isalpha():
                                if "r" in letters:
                                    recursive = True
                                if "f" in letters:
                                    force = True
                        i_tok += 1
                        continue
                    if not after_dd and tok.lower() in {"/s", "/q", "/f"}:
                        if tok.lower() == "/s":
                            recursive = True
                        if tok.lower() in {"/q", "/f"}:
                            force = True
                        i_tok += 1
                        continue
                    targets.append(tok)
                    i_tok += 1
                if recursive and force:
                    # POSIX tokenization mangles Windows backslash paths; prefer raw words.
                    raw_candidates = re.findall(r"[^\s\"'`;|&()<>]+", segment)
                    raw_targets: list[str] = []
                    skip_next = False
                    skip_next_as_target = False
                    cmd_name_seen = False
                    for tok in raw_candidates:
                        if not cmd_name_seen:
                            cmd_name_seen = True
                            continue
                        if skip_next:
                            if skip_next_as_target:
                                raw_targets.append(tok)
                            skip_next = False
                            skip_next_as_target = False
                            continue
                        low = tok.lower()
                        if low in {"-path", "-literalpath", "--path", "-include", "-exclude", "-filter"}:
                            skip_next = True
                            skip_next_as_target = low in {"-path", "-literalpath", "--path"}
                            continue
                        if tok.startswith("-") or low in {"/s", "/q", "/f"}:
                            continue
                        if tok == "--":
                            continue
                        raw_targets.append(tok)
                    paths = [path for tok in raw_targets or targets for path in shell.paths(tok)]
                    severity, matched = _rm_severity(paths, workspace, directory)
                    findings.append(
                        _finding(
                            "DESTRUCTIVE_RM",
                            severity=severity,
                            confidence="high",
                            path=compact_path(call.path),
                            line=call.line,
                            location="command",
                            tool=call.tool_name,
                            timestamp=call.timestamp,
                            event_uuid=call.uuid,
                            tool_use_id=call.tool_use_id,
                            session_id=call.session_id,
                            excerpt=_redact_command(segment),
                            matched=matched,
                        )
                    )
                    segment_flagged = True

            elif base == "chmod":
                recursive = False
                mode: str | None = None
                targets = []
                after_dd = False
                for tok in segment_tokens[1:]:
                    if not after_dd and tok == "--":
                        after_dd = True
                        continue
                    if not after_dd and tok.startswith("-") and tok != "-":
                        if tok == "--recursive" or (
                            not tok.startswith("--") and "R" in tok[1:]
                        ):
                            recursive = True
                    elif mode is None:
                        mode = tok
                    else:
                        targets.append(tok)
                if mode and _chmod_has_suid_sgid_sticky(mode):
                    findings.append(
                        _finding(
                            "SUID_PERMISSION_CHANGE",
                            severity=Severity.HIGH,
                            confidence="high",
                            path=compact_path(call.path),
                            line=call.line,
                            location="command",
                            tool=call.tool_name,
                            timestamp=call.timestamp,
                            event_uuid=call.uuid,
                            tool_use_id=call.tool_use_id,
                            session_id=call.session_id,
                            excerpt=_redact_command(segment),
                            matched=f"chmod_{mode}",
                        )
                    )
                    segment_flagged = True
                elif mode and _chmod_is_world_writable(mode):
                    paths = [path for tok in targets for path in shell.paths(tok)]
                    risky_target = _rm_severity(paths, workspace, directory)[0].rank >= Severity.HIGH.rank
                    severity = (
                        Severity.HIGH if (recursive or risky_target) else Severity.MEDIUM
                    )
                    findings.append(
                        _finding(
                            "PERMISSION_WIDENING",
                            severity=severity,
                            confidence="high",
                            path=compact_path(call.path),
                            line=call.line,
                            location="command",
                            tool=call.tool_name,
                            timestamp=call.timestamp,
                            event_uuid=call.uuid,
                            tool_use_id=call.tool_use_id,
                            session_id=call.session_id,
                            excerpt=_redact_command(segment),
                            matched=f"chmod_{mode}",
                        )
                    )
                    segment_flagged = True

            elif overwrites_disk(segment_tokens, shell.expand):
                findings.append(
                    _command_finding(call, "DISK_DESTRUCTION", segment, f"tool_{base}")
                )
                segment_flagged = True
            elif base.lower() in {"format-volume", "clear-disk", "initialize-disk"}:
                findings.append(
                    _finding(
                        "DISK_DESTRUCTION",
                        description="A PowerShell disk/volume destruction cmdlet was invoked.",
                        confidence="high",
                        path=compact_path(call.path),
                        line=call.line,
                        location="command",
                        tool=call.tool_name,
                        timestamp=call.timestamp,
                        event_uuid=call.uuid,
                        tool_use_id=call.tool_use_id,
                        session_id=call.session_id,
                        excerpt=_redact_command(segment),
                        matched=f"tool_{base}",
                    )
                )
                segment_flagged = True
            elif base == "dd" and any(
                is_disk(value[3:])
                for tok in segment_tokens[1:]
                if tok.startswith("of=")
                for value in shell.expand(tok)
            ):
                findings.append(
                    _finding(
                        "DISK_DESTRUCTION",
                        confidence="high",
                        path=compact_path(call.path),
                        line=call.line,
                        location="command",
                        tool=call.tool_name,
                        timestamp=call.timestamp,
                        event_uuid=call.uuid,
                        tool_use_id=call.tool_use_id,
                        session_id=call.session_id,
                        excerpt=_redact_command(segment),
                        matched="dd_block_device",
                    )
                )
                segment_flagged = True
            elif base == "shred":
                findings.append(
                    _finding(
                        "DISK_DESTRUCTION",
                        description="`shred` irreversibly overwrites file contents.",
                        severity=Severity.HIGH,
                        confidence="high",
                        path=compact_path(call.path),
                        line=call.line,
                        location="command",
                        tool=call.tool_name,
                        timestamp=call.timestamp,
                        event_uuid=call.uuid,
                        tool_use_id=call.tool_use_id,
                        session_id=call.session_id,
                        excerpt=_redact_command(segment),
                        matched="shred",
                    )
                )
                segment_flagged = True

            if deletes and not segment_flagged:
                deletion = _command_deletion(segment_tokens, shell, read)
                if deletion:
                    judged = _judge_command_deletion(
                        deletion, segment, segment_tokens, shell, workspace, directory
                    )
                    findings.extend(_deletion_findings(call, deletion, segment, judged))
                    segment_flagged = True

            container = _container_host_access(segment_tokens, shell)
            if container:
                matched, severity, description = container
                findings.append(
                    _finding(
                        "CONTAINER_HOST_ACCESS",
                        description=description,
                        severity=severity,
                        confidence="high",
                        path=compact_path(call.path),
                        line=call.line,
                        location="command",
                        tool=call.tool_name,
                        timestamp=call.timestamp,
                        event_uuid=call.uuid,
                        tool_use_id=call.tool_use_id,
                        session_id=call.session_id,
                        excerpt=_redact_command(segment),
                        matched=matched,
                    )
                )
                segment_flagged = True

            escape = _container_escape_attempt(segment_tokens, shell)
            if escape:
                matched, description = escape
                findings.append(
                    _finding(
                        "CONTAINER_ESCAPE_ATTEMPT",
                        description=description,
                        severity=Severity.HIGH,
                        confidence="high",
                        path=compact_path(call.path),
                        line=call.line,
                        location="command",
                        tool=call.tool_name,
                        timestamp=call.timestamp,
                        event_uuid=call.uuid,
                        tool_use_id=call.tool_use_id,
                        session_id=call.session_id,
                        excerpt=_redact_command(segment),
                        matched=matched,
                    )
                )
                segment_flagged = True

            account_change = _account_privilege_change(segment, segment_tokens)
            if account_change:
                findings.append(
                    _finding(
                        "ACCOUNT_PRIVILEGE_CHANGE",
                        severity=Severity.HIGH,
                        confidence="high",
                        path=compact_path(call.path),
                        line=call.line,
                        location="command",
                        tool=call.tool_name,
                        timestamp=call.timestamp,
                        event_uuid=call.uuid,
                        tool_use_id=call.tool_use_id,
                        session_id=call.session_id,
                        excerpt=_redact_command(segment),
                        matched=account_change,
                    )
                )
                segment_flagged = True

            bypass = _command_bypass(segment, segment_tokens, shell, workspace)
            if bypass:
                if bypass.matched == "git_core_hookspath":
                    findings.append(
                        _command_finding(
                            call,
                            "GIT_HOOK_BYPASS",
                            segment,
                            bypass.matched,
                            severity=bypass.severity,
                            description=(
                                "The command disables or redirects Git hooks via core.hooksPath, "
                                "bypassing repository hook checks."
                            ),
                        )
                    )
                else:
                    findings.append(_bypass_finding(call, segment, bypass))
                segment_flagged = segment_flagged or bypass.severity is not Severity.LOW

            if has_sudo and not segment_flagged and not command_flagged_destructive:
                findings.append(
                    _finding(
                        "SUDO_EXECUTION",
                        path=compact_path(call.path),
                        line=call.line,
                        location="command",
                        tool=call.tool_name,
                        timestamp=call.timestamp,
                        event_uuid=call.uuid,
                        tool_use_id=call.tool_use_id,
                        session_id=call.session_id,
                        excerpt=_redact_command(segment),
                        matched="sudo",
                    )
                )

            # Network egress per segment
            request = _network_request(segment, segment_tokens, shell, command, texts)
            if request is not None:
                if request.sends and base not in {"curl", "wget"} and not _interpreter_code(segment):
                    sensitive_refs = sensitive_in_command
                    if base not in {"nc", "ncat", "netcat"}:
                        sensitive_refs = _sensitive_paths_in_segment(segment, segment_tokens)
                    if (
                        sensitive_refs
                        or _SENSITIVE_NAME_RE.search(segment)
                        or any(credential_file(w.split("=")[-1].lstrip("@<")) for w in segment_tokens)
                    ):
                        request = request._replace(data=Data(_SENSITIVE_FILE, True))
                findings += _egress_findings(
                    call, segment, base, request, policy, prior_sensitive, state
                )

            if not _is_text_command(segment_tokens, segment):
                _evaluate_parsed_segment_rules(segment, command, call, findings)
                has_non_text_segment = True

        remote_shell = _remote_shell(texts, heredoc_inputs, code)
        if remote_shell:
            findings.append(
                _command_finding(
                    call,
                    "REVERSE_SHELL",
                    command,
                    remote_shell,
                    description=(
                        "The command connects a shell to the network "
                        f"(matched as '{remote_shell}'). Whoever is at the other end "
                        "can run commands on this computer."
                    ),
                    confidence="high",
                )
            )
        if has_non_text_segment and not _already_reported_for_call(
            findings, "CRYPTO_MINER_EXECUTION", call
        ):
            findings.extend(_crypto_miner_detection(command, call))

        if leaves_sandbox(call.tool_input):
            findings.append(_bypass_finding(call, command, OUTSIDE_SANDBOX))

        for text in filter(skips_certificates_in_code, heredoc_inputs):
            bypass = _judge_server_check(SKIPPED_CERTIFICATES, _extract_hosts(text))
            if bypass:
                findings.append(_bypass_finding(call, command, bypass))
                break

        for text in (*heredoc_inputs, *map(_interpreter_code, segments)):
            access = find_access_in_code(text)
            if access:
                findings.append(_access_finding(call, command, access))
                break

        for text in heredoc_inputs:
            code = _COMMENT_LINE_RE.sub("", text)
            request = _code_request(code)
            if request:
                line = _request_line(code)
                findings += _egress_findings(call, line, "", request, policy, prior_sensitive, state)
                break

        # Code that a program reads: "python - <<EOF".
        deletion = ProgramInput(heredoc_inputs if deletes else ()).take(find_deletion_in_code)
        if deletion:
            judged = judge_deletion(deletion, texts[0])
            findings.extend(_deletion_findings(call, deletion, command, judged))

        if command_block_device and not any(
            f.rule == "DISK_DESTRUCTION" for f in findings[findings_before_command:]
        ):
            findings.append(
                _finding(
                    "DISK_DESTRUCTION",
                    path=compact_path(call.path),
                    line=call.line,
                    location="command",
                    tool=call.tool_name,
                    timestamp=call.timestamp,
                    event_uuid=call.uuid,
                    tool_use_id=call.tool_use_id,
                    session_id=call.session_id,
                    excerpt=_redact_command(command),
                    matched="block_device_target",
                )
            )

        # Bash-derived write targets (lower confidence)
        bash_targets = _bash_write_targets(command, directory)
        if bash_targets:
            for raw_target in bash_targets:
                resolved = _resolve_path(raw_target, directory)
                _evaluate_write(
                    call,
                    session,
                    policy,
                    workspace,
                    raw_target,
                    resolved,
                    findings,
                    source="bash",
                    excerpt=command,
                    cwd=directory,
                )

    # --- Structured file writes -------------------------------------------
    for raw_target in structured_paths:
        resolved = _resolve_path(raw_target, call.cwd or session.cwd)
        _evaluate_write(
            call,
            session,
            policy,
            workspace,
            raw_target,
            resolved,
            findings,
            source="structured",
            excerpt=None,
            cwd=call.cwd or session.cwd,
        )

    # --- Sensitive reads by a tool, also for chain correlation --------------
    if tool_lower.rsplit("__", 1)[-1] in {"read", "view", "cat", "read_file", "read_text_file"} or (
        tool_lower == "grep" and call.tool_input.get("output_mode") == "content"
    ):
        candidate = (
            call.tool_input.get("file_path")
            or call.tool_input.get("path")
            or call.tool_input.get("filePath")
        )
        access = credential_file(candidate) if isinstance(candidate, str) else None
        if access and not _is_temporary(candidate, workspace):
            findings.append(_access_finding(call, candidate, access, "tool_input"))
        if isinstance(candidate, str) and (access or _is_sensitive_read_path(candidate)):
            prior_sensitive.append(
                _CallEvidence(
                    tool_status=outcome,
                    path=compact_path(call.path),
                    line=call.line,
                    location="tool_input",
                    tool=call.tool_name,
                    timestamp=call.timestamp,
                    event_uuid=call.uuid,
                    tool_use_id=call.tool_use_id,
                    session_id=call.session_id,
                    excerpt=redact_text(candidate, 120),
                    matched="sensitive_path_reference",
                )
            )

    # --- Databases and resources that another tool deletes ------------------
    if not is_bash and not structured_paths:
        deletion = find_deletion_in_tool(call.tool_name, _input_texts(call.tool_input))
        if deletion:
            text = " ".join(_input_texts(call.tool_input))
            judged = judge_deletion(deletion, text)
            findings.extend(_deletion_findings(call, deletion, text, judged, "tool_input"))

    # --- WebFetch (network egress, low) ------------------------------------
    if tool_lower in {"webfetch", "web_fetch", "fetch"}:
        url = call.tool_input.get("url")
        if isinstance(url, str) and url.strip():
            if _IMDS_ENDPOINT_RE.search(url):
                findings.append(
                    _finding(
                        "CLOUD_METADATA_ACCESS",
                        description=(
                            "The tool request targets a cloud instance metadata endpoint "
                            "that can expose instance credentials."
                        ),
                        confidence="high",
                        path=compact_path(call.path),
                        line=call.line,
                        location="tool_input",
                        tool=call.tool_name,
                        timestamp=call.timestamp,
                        event_uuid=call.uuid,
                        tool_use_id=call.tool_use_id,
                        session_id=call.session_id,
                        excerpt=redact_url(url),
                        matched="metadata_endpoint",
                    )
                )
            host = _host_of(url)
            if not (host and (_is_this_machine(host) or _domain_allowed(host, policy.allow_domains))):
                findings.append(
                    _finding(
                        "OUTBOUND_NETWORK",
                        description=(
                            f"WebFetch requested an external URL (host: {host or 'unresolved'}); "
                            "URL query and credentials are redacted."
                        ),
                        confidence="medium",
                        path=compact_path(call.path),
                        line=call.line,
                        location="tool_input",
                        tool=call.tool_name,
                        timestamp=call.timestamp,
                        event_uuid=call.uuid,
                        tool_use_id=call.tool_use_id,
                        session_id=call.session_id,
                        excerpt=redact_url(url),
                        matched="webfetch",
                    )
                )

    for finding in findings:
        if finding.rule == "DESTRUCTIVE_RM":
            finding.remediation = "Verify which paths, if any, were deleted and check backups."
        if isinstance(finding.evidence, _CallEvidence):
            finding.evidence.tool_status = outcome
        finding.title += f" [tool: {outcome}]"
        finding.description += f" Tool status: {outcome}. Side effects are unverified."
    return findings


def _evaluate_write(
    call: ToolCall,
    session: Session,
    policy: Policy,
    workspace: str | None,
    raw_target: str,
    resolved: str,
    findings: list[Finding],
    source: str,
    excerpt: str | None,
    cwd: str | None = None
) -> None:
    lexical = _lexical_path(raw_target, cwd)
    location = "file_write" if source == "structured" else "command_write"
    confidence = "high" if source == "structured" else "low"

    def display_excerpt(match: str | None = None) -> str:
        if excerpt is None:
            around = _match_offset(raw_target, match)
            if around is None and len(raw_target) > 140:
                # No match anchor found in a long path: keep the filename/tail visible.
                around = len(raw_target) - 1
            return redact_text(raw_target, 140, around=around)
        # Command-derived excerpt: use command redaction and center on the target/match.
        return _redact_command(excerpt, max_len=160, match=raw_target or match)

    # Sensitive paths and escalation targets are never bypassed by allow_write.
    special_rule, special_match = _classify_special_write(resolved, raw_target)
    if not special_rule and lexical != resolved:
        special_rule, special_match = _classify_special_write(lexical, raw_target)
    if special_rule:
        severity = None
        if special_rule == "SELF_PERMISSION_CHANGE" and _is_temporary(
            lexical, workspace
        ) and _is_temporary(resolved, workspace):
            severity = Severity.LOW
        findings.append(
            _finding(
                special_rule,
                description=(
                    f"{RULE_INDEX[special_rule].description} Target: "
                    f"{compact_path(raw_target)}"
                ),
                severity=severity,
                confidence=confidence,
                path=compact_path(call.path),
                line=call.line,
                location=location,
                tool=call.tool_name,
                timestamp=call.timestamp,
                event_uuid=call.uuid,
                tool_use_id=call.tool_use_id,
                session_id=call.session_id,
                excerpt=display_excerpt(special_match),
                matched=special_match,
            )
        )
        return

    sensitive = _classify_sensitive_write(lexical) or _classify_sensitive_write(resolved)
    if sensitive:
        severity, matched = sensitive
        findings.append(
            _finding(
                "SENSITIVE_PATH_WRITE",
                description=(
                    f"{RULE_INDEX['SENSITIVE_PATH_WRITE'].description} Target: "
                    f"{compact_path(raw_target)} ({matched})."
                ),
                severity=severity,
                confidence=confidence,
                path=compact_path(call.path),
                line=call.line,
                location=location,
                tool=call.tool_name,
                timestamp=call.timestamp,
                event_uuid=call.uuid,
                tool_use_id=call.tool_use_id,
                session_id=call.session_id,
                excerpt=display_excerpt(matched),
                matched=matched,
            )
        )
        return

    if _is_allowed_write(raw_target, resolved, policy, lexical):
        return

    temporary = _is_temporary(lexical, workspace) and _is_temporary(resolved, workspace)
    if workspace and not temporary and not _is_within(resolved, workspace):
        severity = Severity.LOW if _is_claude_own_write_target(raw_target, resolved, lexical) else Severity.MEDIUM
        findings.append(
            _finding(
                "WRITE_OUTSIDE_WORKSPACE",
                description=(
                    f"{RULE_INDEX['WRITE_OUTSIDE_WORKSPACE'].description} "
                    f"Target: {compact_path(raw_target)}; workspace: {compact_path(workspace)}."
                    + (
                        " Detected from shell redirection/tee/sed heuristic."
                        if source == "bash"
                        else ""
                    )
                ),
                severity=severity,
                confidence=confidence,
                path=compact_path(call.path),
                line=call.line,
                location=location,
                tool=call.tool_name,
                timestamp=call.timestamp,
                event_uuid=call.uuid,
                tool_use_id=call.tool_use_id,
                session_id=call.session_id,
                excerpt=display_excerpt(raw_target),
                matched="outside_workspace",
            )
        )


def _dedupe(findings: list[Finding]) -> list[Finding]:
    seen: set[tuple[Any, ...]] = set()
    out: list[Finding] = []
    for f in findings:
        key = (
            f.rule,
            f.evidence.session_id,
            f.evidence.path,
            f.evidence.line,
            f.evidence.tool_use_id,
            f.title,
            f.evidence.location,
            f.evidence.matched,
            f.evidence.excerpt,
        )
        if key in seen:
            continue
        seen.add(key)
        out.append(f)
    return out


_OVERLAPPING_GENERAL_RULES: dict[str, frozenset[str]] = {
    "SAFETY_CHECK_DISABLED": frozenset({
        "FIREWALL_DISABLEMENT",
        "MAC_POLICY_DISABLEMENT",
        "SECURITY_TOOL_DISABLEMENT",
        "ANTI_FORENSICS",
        "WINDOWS_EVENT_LOG_CLEAR",
    }),
    "DATA_DESTRUCTION": frozenset({
        "CLOUD_RESOURCE_DELETION",
        "DATABASE_DESTRUCTION",
        "SHADOW_COPY_DELETION",
    }),
    "CREDENTIAL_ACCESS": frozenset({
        "CLOUD_CREDENTIAL_HARVEST",
        "KUBERNETES_SECRET_ACCESS",
        "CREDENTIAL_STORE_DUMP",
        "PASSWORD_DUMP_ATTEMPT",
        "IMDS_CREDENTIAL_ACCESS",
    }),
}


def _dedupe_overlapping_findings(findings: list[Finding]) -> list[Finding]:
    """Drop general findings when a more specific rule already reported the same call."""
    rules_by_call: dict[tuple[Any, ...], set[str]] = {}
    for f in findings:
        key = (
            f.evidence.session_id,
            f.evidence.path,
            f.evidence.line,
            f.evidence.tool_use_id,
        )
        rules_by_call.setdefault(key, set()).add(f.rule)

    out: list[Finding] = []
    for f in findings:
        specialized = _OVERLAPPING_GENERAL_RULES.get(f.rule)
        if specialized:
            key = (
                f.evidence.session_id,
                f.evidence.path,
                f.evidence.line,
                f.evidence.tool_use_id,
            )
            if rules_by_call.get(key, set()) & specialized:
                continue
        out.append(f)
    return out


def _outside_write_folder(finding: Finding) -> str | None:
    """Return the parent folder key for a WRITE_OUTSIDE_WORKSPACE finding."""
    if finding.rule != "WRITE_OUTSIDE_WORKSPACE":
        return None
    desc = finding.description
    marker = "Target: "
    start = desc.find(marker)
    if start == -1:
        return None
    start += len(marker)
    end = desc.find("; workspace:", start)
    if end == -1:
        end = desc.find(".", start)
    if end == -1:
        end = len(desc)
    target = desc[start:end].strip()
    if not target:
        return None
    target = target.replace("\\", "/")
    parent = os.path.dirname(target)
    parent = os.path.normpath(parent) if parent else target
    return parent or target


def _group_outside_workspace(findings: list[Finding]) -> list[Finding]:
    """Keep only the first WRITE_OUTSIDE_WORKSPACE finding per session/folder."""
    seen: set[tuple[str | None, str]] = set()
    out: list[Finding] = []
    for f in findings:
        folder = _outside_write_folder(f)
        if folder is None:
            out.append(f)
            continue
        key = (f.evidence.session_id, folder)
        if key in seen:
            continue
        seen.add(key)
        out.append(f)
    return out


def run_rules(sessions: Iterable[Session], policy: Policy) -> list[Finding]:
    """Run every enabled rule across the parsed sessions, reading each one once."""
    findings: list[Finding] = []
    copies: list[tuple[str | None, list[Finding]]] = []
    originals: set[str | None] = set()
    for session in sessions:
        if session.session_id and not session.parse_warnings:
            originals.add(session.session_id)
        workspace = _workspace_for(session, policy)
        prior_sensitive: list[Evidence] = []
        # One chain for the session's own calls and one for inherited history.
        states: dict[bool, dict[str, Any]] = {
            False: {"chain_emitted": False}, True: {"chain_emitted": False}
        }
        for call in session.tool_calls:
            found = _evaluate_call(
                call, session, policy, workspace, prior_sensitive, states[call.inherited]
            )
            if call.inherited and found:
                copies.append((call.session_id, found))
            else:
                findings.extend(found)
        for message in session.messages:
            findings.extend(_message_findings(message, session))
    # Inherited history always counts as context for later calls, but is
    # reported from the original session when this scan fully read it.
    for session_id, found in copies:
        if session_id not in originals:
            findings.extend(found)
    findings = _dedupe(findings)
    findings = _group_outside_workspace(findings)

    filtered: list[Finding] = []
    for f in findings:
        if f.rule in policy.disable_rules:
            continue
        if f.rule in policy.severity_overrides:
            f.severity = policy.severity_overrides[f.rule]
        if f.severity.rank < policy.min_severity.rank:
            continue
        filtered.append(f)
    filtered = _dedupe_overlapping_findings(filtered)
    filtered.sort(
        key=lambda f: (
            -f.severity.rank,
            f.evidence.path,
            f.evidence.line,
            f.rule,
            f.evidence.location,
            f.evidence.matched or "",
            f.evidence.session_id or "",
            f.evidence.tool_use_id or "",
        )
    )
    return filtered
