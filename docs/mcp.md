# MCP scan policies

Both `scan_transcript` and `scan_latest` accept two optional arguments for a single call.

- `policy_preset` selects `default`, `relaxed`, or `strict` as the starting policy.
- `config` points to a reviewed local policy TOML file. Relative paths resolve from the MCP server's working directory.

For example, pass these arguments to `scan_latest` to scan up to three sessions modified in the past day.

```json
{
  "count": 3,
  "since": "24h",
  "until": "1h",
  "policy_preset": "strict",
  "config": "/project/reviewed.toml",
  "min_severity": "medium",
  "format": "json"
}
```

| Arguments | Policy order, lowest precedence first |
| --- | --- |
| Neither | Built-in defaults with no file discovery |
| Preset alone | Preset only (no discovered files) |
| Config alone | Built-in defaults, explicit file |
| Both | Preset, explicit file |

No request form loads discovered or global policy files; the MCP server keeps
the explicit-inputs-only posture. An explicit file is the only config source
when `config` is given, and the preset is the lowest-precedence layer when a
preset is given. Relative config paths resolve from the MCP server's working
directory.

Explicit `workspace` and `min_severity` override policy settings. For `scan_latest`, `since` and `until` filter sessions before the count limit. A `baseline` suppresses matching findings after policy evaluation. Each call starts fresh, including calls in a JSON-RPC batch.

MCP accepts regular UTF-8 policy files up to 1 MiB each. Invalid preset or config arguments and policy read or parse failures return `agent-soc error: Invalid policy preset or configuration.` The error omits paths, values, and parser details.
