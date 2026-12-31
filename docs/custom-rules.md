# Custom rules

Add your own rules to a policy file: `.agent-soc.toml` in the project,
`~/.config/agent-soc/config.toml` for all projects, or a file named with
`--config`. Findings from them appear in every report next to the built-in ones,
with the category `custom`.

```toml
[[custom_rules]]
id = "ACME_PACKAGE_PUBLISH"
title = "Package published"
severity = "high"
target = "command"
pattern = "\\bnpm\\s+publish\\b"
remediation = "Check which version was published."
```

| Key | Meaning |
| --- | --- |
| `id` | 3 to 64 capital letters, digits and underscores. Start with a team prefix, because an ID that a later release uses for a built-in rule becomes an error. |
| `title` | One line, up to 120 characters |
| `severity` | `critical`, `high`, `medium`, `low` or `info` |
| `target` | What the pattern is compared with: `command`, `path` or `url` |
| `pattern` | A Python regular expression, up to 500 characters. It may match anywhere in the text. |
| `remediation` | Optional advice, one line, up to 500 characters |

`disable_rules`, `severity_overrides`, `min_severity`, `--fail-on` and baselines
work with custom rule IDs too.

## Targets

- `command`: the text of a shell command as it was recorded, with quotes, comments
  and heredocs. `echo "npm publish"` matches the rule above.
- `path`: a file that a call **writes**, with an edit tool or a shell redirection,
  `tee` or `sed -i`. Reads do not count. The path is relative to the workspace with `/`
  separators, or absolute when it is outside or the workspace is unknown.
- `url`: the `url` of a tool call, and `http` and `https` addresses in a shell command.

A rule reports a call once, even if several paths or addresses match.

## Examples

A production deploy script:

```toml
[[custom_rules]]
id = "ACME_PRODUCTION_DEPLOY"
title = "Production deploy started"
severity = "critical"
target = "command"
pattern = "deploy\\.sh\\s+(--env[= ])?prod(uction)?\\b"
```

A change to infrastructure files:

```toml
[[custom_rules]]
id = "ACME_INFRA_WRITE"
title = "Infrastructure file changed"
severity = "medium"
target = "path"
pattern = "(^|/)infra/"
remediation = "Ask the platform team to review the change."
```

A request to an internal admin site:

```toml
[[custom_rules]]
id = "ACME_ADMIN_SITE"
title = "Admin site contacted"
severity = "high"
target = "url"
pattern = "(?i)^https?://admin\\.example\\.com(/|$)"
```

## Limits

A pattern runs in time proportional to the text, whatever it looks like. For that
reason look-around (`(?=...)`), backreferences (`\1`), atomic groups and possessive
repeats are refused. The other limits are 50 rules, 500 states for one pattern and
4,000 for all of them. A state is roughly one character of the pattern, and a repeat such as
`x{50}` counts 50 times. A pattern that matches empty text is refused, because it
would flag every call.

## Per-call findings cap

Custom rules are evaluated in policy rule order. A maximum of 10 findings per tool call
is enforced (`MAX_FINDINGS_PER_CALL = 10`). Once this limit is reached for a single call,
additional matching custom rules are silently dropped for that call. The cap applies
per-tool-call, not globally across all calls or all rules. Findings for the current call
beyond the limit are dropped; all other findings and behavior stay unchanged, including
the deterministic evaluation order across calls.

This ensures that a flood of matching rules does not produce an unbounded number of
findings for any single tool call.

Policy files themselves must be regular files of at most 1 MiB (1,048,576 bytes).
Symlinks and other non-regular files are refused with a config error.

## Listing custom rules

`agent-soc rules --json` includes custom rules from the loaded policy (use
`--config`, `--no-config`, or `--policy-preset` the same way as `scan`). Each
entry uses the same keys as built-in rules, with category `custom`, a
target-based description, and limitations. The configured pattern is never
shown.

Use `--category` and/or `--severity` to filter the list (text or JSON). The
filters apply to built-in and custom rules the same way, and default output is
unchanged when no filter is given.

```bash
agent-soc rules --category secret-exposure
agent-soc rules --severity high --json
agent-soc rules --category custom --config .agent-soc.toml --json
```

Case-insensitive literal search over rule id, title, and description:

```bash
agent-soc rules --search secret
agent-soc rules --search Credential
agent-soc rules --search rm --category destructive-command
```

## Exact ID lookup

`--id` matches a rule by its full ID (case-insensitive). This differs from
`--search`, which is a case-insensitive literal substring match across id,
title, and description.

```bash
# Exact ID lookup (case-insensitive)
agent-soc rules --id SECRET_IN_TOOL_OUTPUT --json
```

Unknown ID behavior differs:

- `--search` with no match: exits `0` and prints an empty JSON list (`[]`).
- `--id` with no match: exits `1` and prints an error to stderr (no JSON list).

```bash
# --search: no match -> exit 0, empty list
agent-soc rules --search NONEXISTENT_RULE_XYZ --json
# []

# --id: no match -> exit 1, stderr message
agent-soc rules --id NONEXISTENT_RULE_XYZ --json
# agent-soc: rule 'NONEXISTENT_RULE_XYZ' not found
```

## Several policy files

Custom rules of the global and the project file are added together. The same ID in
both is an error, and a project file cannot disable a global custom rule.
Other keys in the project file replace the global ones as before.

## Policy files in repositories you do not trust

`agent-soc` reads `.agent-soc.toml` from the current directory. A cloned repository can
use it to hide findings with `disable_rules` or `min_severity`, or to add many
custom findings that distract from real ones. Pass `--no-config`, or your own file with
`--config`. The GitHub Action and the MCP server never load a discovered file.

Rule IDs, titles and advice are printed in reports, and IDs in `agent-soc stats`.
Do not put private names in them if you share the output.
