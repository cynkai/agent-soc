# Review one configuration offline

Supply one UTF-8 file on stdin (examples for a POSIX shell):

```sh
python -m agent_soc.config_audit skill < SKILL.md
python -m agent_soc.config_audit mcp < .mcp.json
```

The module reads at most 256 KiB plus one overflow byte. It reads only stdin:
it does not take a path, discover files, follow symlinks, resolve environment
references, start servers or contact endpoints. It writes no files and sends
no telemetry.

Exit 0 returns JSON review flags, including an empty list when nothing matched.
Exit 2 returns a fixed error for a missing or unknown mode, or for oversized or
rejected input.

Server findings list a 1-based `server` index and sorted `flags`; only servers
with at least one flag appear. MCP flags are `endpoint`, `http-reference`,
`credential-argument`, `credential-binding` and `broad-tools`. Skill output
has a sorted top-level `flags` list using `broad-tools`, `credential-mention`
and `http-reference`.

## Privacy

Server numbers start at one in JSON input order. Output includes only the
server count, flagged server indices and fixed flag labels: server names,
commands, arguments, URLs, environment and header values, and skill text are
never echoed. JSON output is ASCII-escaped, so input cannot inject terminal
control sequences. Error output is the fixed `{"error":"invalid input"}`.

The server count and flagged indices are still visible and can reveal the
shape of a configuration. Keep reports private, avoid placing secrets in shell
history, and remember that the input remains in process memory.

## What triggers review

* MCP JSON requires `mcpServers` with a nonempty command, url or serverUrl per
  entry. Duplicate keys, non-string values where strings are required and
  non-standard `NaN`/`Infinity` constants are rejected. Review endpoint
  declarations (including localhost), HTTP(S) arguments, credential-like
  argument names and nonempty bindings whose env/header name looks
  credential-like, including placeholders. `autoApprove` and `allowedTools`
  lists trigger review for wildcards, shell-like tools or ten or more entries.
* Skills require `---` front matter. Text matching checks `allowed-tools`
  for shell or wildcard access and the whole file for credential terms and
  HTTP(S) references. Documentation examples can trigger these checks.

## Limitations

These are heuristics. They do not validate YAML or full client schemas,
recognize arbitrary secret values, inspect runtime tool inventories, determine
effective permissions or establish exposure. Unknown JSON fields are ignored.
Only the first `allowed-tools` header is reviewed, and any token resembling
shell or wildcard access in it can trigger a flag. Flags and their absence are
review leads, not proof of risk or safety.

The bundled transcript-review skill and stdio MCP server do not automatically
run this check.
