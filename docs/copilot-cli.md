# Audit GitHub Copilot CLI sessions

```sh
agent-soc sessions --source copilot --since 7d
agent-soc scan --latest --source copilot --strict-coverage
agent-soc replay --latest --source copilot --output replay.html
agent-soc scan ./events.jsonl
```

The default source remains Claude Code. Use `--source all` to include Copilot
alongside the other agents. Discovery reads only metadata. It looks under
`~/.copilot/session-state/<session id>/` for `events.jsonl` and for the
numbered archives of a rotated log. Use `--copilot-dir PATH` for a different
root, for example `"$COPILOT_HOME/session-state"`. MCP `list_sessions` and
`scan_latest` accept `source="copilot"`, `copilot_dir`, `since` and `until`.

## Recording format and limits

The parser follows the [event schema](https://github.com/github/copilot-sdk/blob/v2.0.16/nodejs/src/generated/session-events.ts),
the [event order](https://github.com/github/copilot-sdk/blob/v2.0.16/docs/features/streaming-events.md)
and the [storage layout](https://github.com/github/copilot-sdk/blob/v2.0.16/docs/features/session-persistence.md)
of `github/copilot-sdk` v2.0.16. These formats can change.

A call that succeeded is completed, a call that failed is failed, a call whose
permission was denied is denied, and a call without a recorded end is pending.
Calls that the user requested directly are not agent actions and are left out.
Sessions in the older `~/.copilot/history-session-state` format are not read.

Files are opened read-only. The limits are 8 MiB per line and 256 MiB per file.
Malformed or over-limit input produces coverage warnings.
