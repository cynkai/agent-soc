# Limitations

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
- **Little prevention.** Only the [before-a-call hook](hooks.md), `PreToolUse` for
  Claude Code and `BeforeTool` for Gemini CLI, can stop a call, and it judges each call
  alone. Everything else looks at recorded sessions.
  `agent-soc` is no sandbox.
- CLI `scan` and MCP `scan_transcript` accept Claude Code JSONL, Codex
  `session_meta` and `response_item` calls/results in JSONL or JSONL.zst,
  Gemini CLI `session-*.json` / `session-*.jsonl` chats, Copilot CLI
  `events.jsonl`, Cline/Roo Code `api_conversation_history.json`, and OpenCode
  SQLite databases (`.db`, `.sqlite`, `.sqlite3`).
  A Codex `exec` script is listed as the commands, file changes and MCP calls
  that Codex recorded for it. Older rollouts and the history copied into a
  subagent's file have no such records, so there only the text that a script
  printed is checked for secrets. Commands typed by the user are not listed.
  A forked Codex subagent's file starts with a copy of its parent's history.
  Those calls keep the parent's session ID, and are reported from the parent's
  file alone when the same scan includes it.
  Directory scans via `scan <dir>` include JSONL, JSONL.zst and `opencode.db`.
  CLI `scan --latest` and MCP `scan_latest` accept `source` (`claude-code`
  default, `codex`, `opencode`, `gemini`, `copilot`, `cline`, or `all`) along
  with `claude_dir`, `codex_dir`, `gemini_dir`, `copilot_dir`, `cline_dir`,
  and `opencode_db`. For metadata-only listing, use
  `agent-soc sessions --source all --search rollout --limit 10`.
  Source defaults to `claude-code`. Choose `codex` for `~/.codex/sessions`
  (override with `--codex-dir`), `gemini` for `~/.gemini/tmp/` (override with
  `--gemini-dir`), `copilot` for `~/.copilot/session-state/` (override with
  `--copilot-dir`), `cline` for VS Code's `Code/User/globalStorage/`
  (override with `--cline-dir`), or `opencode` for
  `$XDG_DATA_HOME/opencode/opencode.db` / `~/.local/share/opencode/opencode.db`
  (override with `--opencode-db`, which also accepts a backup file or a
  directory of `*.db`/`*.sqlite`/`*.sqlite3` backups). Search matches displayed
  paths without regard to case before the newest-first limit. MCP
  `list_sessions` accepts `source`, `claude_dir`, `codex_dir`, `gemini_dir`,
  `copilot_dir`, `cline_dir`, `opencode_db`, and `search` too. MCP
  `scan_latest` and `list_sessions` also accept optional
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

## How it works

1. **Parse** — `src/agent_soc/parsers/claude_code.py` reads Claude Code JSONL:
   `assistant` messages carry `tool_use` blocks (`name`, `input`, `id`);
   `user` messages carry matching `tool_result` blocks. User and assistant
   message text is read as messages, and known key formats in a message are
   reported by `SECRET_IN_MESSAGE`. Malformed lines are
   reported as warnings instead of aborting. No transcript contents are copied
   into the repository or sent anywhere.
2. **Evaluate** — `src/agent_soc/rules.py` applies the [rules](rules.md) in session
   order, using the transcript `cwd` (or `--workspace`) for scope checks and a
   lightweight shell splitter for `Bash` commands.
3. **Report** — `src/agent_soc/report.py` emits JSON (schema `1.0`) and
   Markdown with severity, confidence, transcript path/line/timestamp/tool,
   masked excerpt, related evidence, rule-specific remediation guidance, warnings, and limitations.

All processing is local. The package contains no telemetry and makes no
outbound network connections; `mcp` only speaks JSON-RPC over stdio.
