---
name: agent-soc
description: Audit local AI coding agent transcripts (Claude Code JSONL) for security issues — secret exposure, destructive shell commands, out-of-scope writes, external transfer attempts, and self-permission changes. Use after an agent session, before sharing logs, or when asked "what did the agent actually do?", "did the agent leak secrets?", or "audit this session". Local-only and read-only; excerpts are masked.
license: MIT
compatibility: Requires Python 3.10+ and the `agent-soc` CLI (`pip install git+https://github.com/cynkai/agent-soc.git` or `pip install .` from a checkout).
metadata:
  author: cynkai
  version: "0.1.0"
---

# agent-soc — session security audit

Use this skill to turn a recorded coding-agent session into an evidence-backed
security report. Everything runs locally; never upload transcripts or reports to
a third-party service unless the human explicitly asks.

## When to use

- After a risky or long agent session, to check what tools ran.
- Before pasting a transcript or report into an issue or chat.
- When the user asks whether secrets were exposed, destructive commands ran,
  files outside the repo were changed, or data was sent externally.
- When reviewing changes to agent config (`CLAUDE.md`, `.claude/settings*.json`,
  `.mcp.json`, CI workflows, hooks).
- When the user explicitly asks to review one supplied `SKILL.md` or MCP JSON
  configuration; that uses the separate stdin-only `config-audit` command below.

## Commands

Run from a shell (or via the MCP tools `scan_transcript`, `scan_latest`,
`list_sessions`, `list_rules` if the `agent-soc` MCP server is configured):

```bash
# Audit the most recent Claude Code transcript (Markdown to stdout)
agent-soc scan --latest

# Audit the most recent Codex, OpenCode, or combined session
agent-soc scan --latest --source codex
agent-soc scan --latest --source opencode
agent-soc scan --latest --source all

# Audit a specific transcript or directory, writing both reports
agent-soc scan ~/.claude/projects/<project>/<session>.jsonl \
  --format json --json /tmp/agent-soc-report.json --md /tmp/agent-soc-report.md

# List local transcripts (metadata only)
agent-soc sessions --source all --search rollout --limit 10

# List rules and their limitations
agent-soc rules --json

# CI gate: exit code 2 if any high or critical finding is present
agent-soc scan --latest --quiet --fail-on high

# Separate explicit-input config review (stdin only, not a transcript scan)
agent-soc config-audit mcp < .mcp.json
agent-soc config-audit skill < SKILL.md
```

Useful flags: `--workspace DIR` (allowed write root), `--config FILE`
(policy TOML), `--min-severity`, `--fail-on`, `--no-config`.

## How to interpret results

1. Read the summary counts first, then each finding's `rule`, `evidence.line`,
   `evidence.location`, `matched`, and `excerpt`.
2. Findings are indicators, not proof. Confirm against the cited transcript
   line and the current repository state before telling the user something
   leaked or was destroyed.
3. `POSSIBLE_EXFIL_CHAIN` means a secret/sensitive read appeared before an
   outbound transfer in the same session; treat the credential as exposed until
   verified, but note it can fire on legitimate transfers.
4. `WRITE_OUTSIDE_WORKSPACE` from `command_write` has low confidence (shell
   redirection heuristic).
5. If there are no findings, say so but repeat the limitation: pattern-based
   detection cannot prove a session was safe.
6. Never reproduce raw secrets. The CLI already masks excerpts; if you quote the
   transcript yourself, quote only the masked excerpt.
7. `config-audit` returns only server counts, indices and fixed flag labels.
   Treat them as heuristic review leads, not proof of risk or safety.

## Reporting back

- Lead with: number of sessions scanned, findings by severity, and the top
  actionable items with transcript file + line references.
- Include the remaining limitations paragraph from the report.
- Suggest concrete next steps: rotate credential, revert file, review CI/config
  diff, allowlist intentional paths/domains in `.agent-soc.toml`, or disable a
  noisy rule.

## Privacy

- Local files only. No telemetry, no network calls.
- Do not commit real transcripts or reports containing personal paths; use
  synthetic fixtures for tests.
