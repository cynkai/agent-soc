# Policy configuration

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

## Quickstart

```bash
# 1) Scan with a built-in preset (no config file needed)
agent-soc scan path/to/session.jsonl --policy-preset strict --fail-on high

# 2) Scan with a policy file (repeatable tuning + custom rules in .agent-soc.toml)
agent-soc scan path/to/session.jsonl --config .agent-soc.toml --fail-on high

# 3) Baseline reviewed findings, then keep failing only on new matches
agent-soc scan path/to/session.jsonl --config .agent-soc.toml --write-baseline baseline.json
agent-soc scan path/to/session.jsonl --config .agent-soc.toml --baseline baseline.json --fail-on high
```

Policy files can also define custom `[[custom_rules]]` (command/path/url matchers). See [Policy configuration](#policy-configuration), [Baseline suppression](#baseline-suppression), and [Custom rules](custom-rules.md).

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
