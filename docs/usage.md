# Using agent-soc

## Install

Requires Python 3.10+ and `zstandard` for compressed rollouts
(`tomli` only on Python 3.10).

```sh
uvx agent-soc demo                 # run it without installing, with uv
uv tool install agent-soc          # or install it with uv
python -m pip install agent-soc    # or with pip
python -m pip install .            # from a checkout
python -m pip install "git+https://github.com/cynkai/agent-soc.git@v0.5.1"
```

Releases are published on PyPI: <https://pypi.org/project/agent-soc/>.
No npm package is published; the npm name is a separate decision.

<details>
<summary>Prefer a pinned archive (reviewable snapshot)?</summary>

To run a reviewable snapshot instead, use the
`v0.5.1` release commit from the GitHub archive. This downloads and executes
code with your user permissions, and each run needs network access to GitHub
and your package index. The pin covers the project, not its build or runtime
dependencies.

```sh
uvx --isolated --no-cache --from https://github.com/cynkai/agent-soc/archive/19b85b7204dfd5ef25424f628314231be45048e2.zip agent-soc demo
```

In an activated, disposable Python 3.10+ virtual environment, you can install
the same snapshot instead. It stays installed in that environment.

```sh
python -m pip install --no-cache-dir https://github.com/cynkai/agent-soc/archive/19b85b7204dfd5ef25424f628314231be45048e2.zip
agent-soc demo
```

Before running either archive command, review the
[pinned revision](https://github.com/cynkai/agent-soc/tree/19b85b7204dfd5ef25424f628314231be45048e2)
and trust the package sources you use.

Maintainers: from a trusted checkout run `python tests/test_quickstart.py FULL_COMMIT_SHA`
with the reviewed 40-character SHA. This downloads and runs the pinned demo
via `uvx` and compares the generated player with `docs/demo.html`. Ordinary
pytest runs only check the links offline.

</details>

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
| Cline and Roo Code | VS Code's `Code/User/globalStorage/` under `~/Library/Application Support/` (macOS), `$XDG_CONFIG_HOME` or `~/.config` (Linux), or `%APPDATA%` (Windows); override with `--cline-dir` | `api_conversation_history.json` |

```sh
# 1) List recent local sessions (metadata only)
agent-soc sessions --source all --limit 10

# 2) Scan the most recent session for an agent
agent-soc scan --latest --source claude-code
agent-soc scan --latest --source codex
agent-soc scan --latest --source gemini
agent-soc scan --latest --source copilot
agent-soc scan --latest --source cline
agent-soc scan --latest --source opencode

# 3) Or scan a specific transcript file, directory, or OpenCode DB
agent-soc scan ~/.claude/projects/<project>/<session>.jsonl
agent-soc scan ~/.codex/sessions/
agent-soc scan ~/.gemini/tmp/
agent-soc scan ~/.copilot/session-state/
agent-soc scan ~/.local/share/opencode/opencode.db
```

Use `--json report.json` / `--md report.md` to save a report, or `--fail-on high` for CI gating.

## Choose an output format

| Format | Use when | Exact command / flags |
| --- | --- | --- |
| Text | Reading findings in a terminal | `agent-soc scan <path>` (default in a terminal), or `--format text` anywhere. |
| Markdown | A file or a PR comment | `agent-soc scan <path> --format md` (default for files and pipes). Save to a file: `--md report.md`. |
| JSON | Automation, scripts, or custom post-processing | `agent-soc scan <path> --format json` (stdout) or `--json report.json`. |
| SARIF | GitHub Code Scanning or other SARIF-compatible tools | `agent-soc scan <path> --format sarif` (stdout) or `--sarif report.sarif`. See [Upload findings to GitHub Code Scanning (SARIF)](ci.md#upload-findings-to-github-code-scanning-sarif). |
| JUnit XML | Test-report consumers and CI systems that read JUnit XML | `agent-soc scan <path> --format junit` (stdout) or `--junit report.xml`. |
| CSV | Spreadsheet or offline triage of findings | `agent-soc scan <path> --format csv` (stdout) or `--csv report.csv`. Header: `rule_id,title,severity,category,source,session,path,line,evidence`. |
| HTML report | Sharing a styled report, or printing it to PDF from the browser | `agent-soc scan <path> --html report.html` (or `--format html` to stdout). The print view drops the filter and copy/download controls, repeats table headers across pages, keeps colors and borders, prints link targets next to their text, and ends with a footer showing the generation time, package version and built-in rule count. |
| HTML (offline replay) | Step-by-step incident review in a browser (not a `scan` report format) | `agent-soc replay <transcript> -o replay.html`, `agent-soc replay --latest -o incident.html`, or `agent-soc demo -o replay.html`. See [Replay an incident offline](#replay-an-incident-offline). |

`scan` can write multiple report files in one run (for example `--json report.json --md report.md --sarif report.sarif`). For CI gating, see [Use as a CI/PR gate](ci.md); for full flag details, run `agent-soc scan --help`.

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

`agent-soc scan <transcript> --format json` emits machine-readable output (Markdown, JSON, SARIF, JUnit, CSV, and HTML are also supported):

```json
{
  "schema_version": "1.0",
  "tool": { "name": "agent-soc", "version": "0.5.1" },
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

## Replay an incident offline

[**Investigate a build change on GitHub**](investigate.md) (no download)
· [Download the offline player](demo.html)
· [6-second replay GIF](replay.gif)

```sh
agent-soc demo -o replay.html        # generate the offline replay locally
agent-soc replay --latest -o incident.html  # replay your newest local session
```

![Event 5 of 6: the curl attempt triggers two critical findings, including a reference to the read at line 4](demo.png)

The HTML replay shows only selected executable names, tool categories, line numbers, and finding labels with fixed rule guidance; arguments, paths, results, and chat stay out of the HTML. Review the activity pattern before sharing.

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

## Troubleshooting

- **No logs found / path mismatch:** `agent-soc scan --latest --source <source>` exits `1` with `no <source> transcripts found...` when the selected source directory/DB is empty or not where the CLI looks. Check the source root (`--claude-dir`, `--codex-dir`, `--gemini-dir`, `--copilot-dir`, `--cline-dir`, `--opencode-db`) or try `--source all`; use `agent-soc sessions --source all` to list what the CLI can see (metadata only). For an explicit path, a missing/unreadable path or an empty directory fails with `missing or unreadable input, or empty directory...`; an existing but unsupported/malformed file fails with `no supported transcripts could be parsed` and a supported-format hint.
- **Exit code `2` vs `1`:** `2` means `--fail-on` matched findings (CI gate). `1` means a scan/config/input error (for example missing/unreadable input, no sessions found for `--latest`/time window, no supported transcripts parsed, skipped files, or invalid config/baseline). See [exit codes](ci.md) for a summary.
- **Report output flags:** choose the stdout format with `--format text|md|json|sarif|junit|html|csv` (default: `text` in a terminal, `md` for files and pipes). Write report files with `--json report.json`, `--md report.md`, `--html report.html`, `--sarif report.sarif`, `--csv report.csv`, and/or `--junit report.xml` (you can combine them in one scan). Example: `agent-soc scan path/to/session.jsonl --format sarif --sarif report.sarif`.
- **Scanning a specific file vs directory:** `agent-soc scan` accepts a transcript file, a directory, or an OpenCode DB path. A directory is walked for supported transcripts (`.jsonl`, `.jsonl.zst`, Gemini `session-*.json`, Cline/Roo Code `api_conversation_history.json`, `opencode.db`); pass one file/DB to scan only that input. To discover local sessions first, run `agent-soc sessions --source all` and then scan the selected path.
