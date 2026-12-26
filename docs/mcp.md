# MCP scan policies

Both `scan_transcript` and `scan_latest` accept two optional arguments for a single call.

- `policy_preset` selects `default`, `relaxed`, or `strict` as the starting policy.
- `config` points to a reviewed local policy TOML file. Relative paths resolve from the MCP server's working directory.

For example, pass these arguments to `scan_latest` to scan up to three sessions modified in the past day.

```json
{
  "count": 3,
  "since": "24h",
  "policy_preset": "strict",
  "config": "/project/reviewed.toml",
  "min_severity": "medium",
  "format": "json"
}
```

| Arguments | Policy order, lowest precedence first |
| --- | --- |
| Neither | Built-in defaults with no file discovery |
| Preset alone | Preset, global config, server working directory's `.agent-soc.toml` |
| Config alone | Built-in defaults, explicit file |
| Both | Preset, explicit file |

An explicit file skips discovery. Review discovered files before requesting a preset alone, including `default`. The global file is `$XDG_CONFIG_HOME/agent-soc/config.toml` or `~/.config/agent-soc/config.toml`.

Explicit `workspace` and `min_severity` override policy settings. For `scan_latest`, `since` filters sessions before the count limit. A `baseline` suppresses matching findings after policy evaluation. Each call starts fresh, including calls in a JSON-RPC batch.

MCP accepts regular UTF-8 policy files up to 1 MiB each. Invalid preset or config arguments and policy read or parse failures return `agent-soc error: Invalid policy preset or configuration.` The error omits paths, values, and parser details.
