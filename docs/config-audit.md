# Review one skill or MCP configuration offline

This is a separate explicit-input review, not transcript scanning
(`agent-soc scan` or `agent-soc demo`). It reviews one `SKILL.md` or MCP JSON
configuration passed on stdin, or a bundled synthetic example with `--example`,
and returns heuristic review flags. It does not read recorded sessions,
discover configuration files, resolve environment references, start servers or
contact endpoints.

## Try the bundled synthetic examples

From a checkout with Python 3.10+ (no install, network, personal configuration
or transcript needed; POSIX shell):

```sh
PYTHONPATH=src python -m agent_soc.config_audit mcp --example
```

Expected JSON:

```json
{"servers": 3, "findings": [{"server": 2, "flags": ["broad-tools", "credential-binding", "endpoint"]}, {"server": 3, "flags": ["credential-argument", "http-reference"]}]}
```

The fake MCP example has three servers; server 1 is clean and omitted from
`findings`. Use `skill` instead of `mcp` to review the fake skill, which
returns `{"flags": ["broad-tools", "credential-mention", "http-reference"]}`.
Both synthetic inputs live at [`examples/config-audit/`](../examples/config-audit/README.md)
for inspection; they contain only placeholder strings and `.invalid` hosts. Do
not install or run them as real configuration.

After installation, `agent-soc config-audit mcp --example` and
`agent-soc config-audit skill --example` use the bundled copies.

## Review your own configuration

Supply one UTF-8 file on stdin (examples for a POSIX shell):

```sh
agent-soc config-audit skill < SKILL.md
agent-soc config-audit mcp < .mcp.json
```

`python -m agent_soc.config_audit skill` and `... mcp` are equivalent; for
example, `PYTHONPATH=src python -m agent_soc.config_audit mcp < examples/config-audit/mcp.json`
reads the bundled example file through stdin.

The review reads at most 256 KiB plus one overflow byte. It reads only stdin:
it does not take a path, discover files, follow symlinks, resolve environment
references, start servers or contact endpoints. It writes no files and sends
no telemetry.

Exit 0 returns JSON review flags, including an empty list when nothing matched.
Exit 2 returns a fixed error for a missing or unknown mode, or for oversized or
rejected input.

Server findings list a 1-based `server` index and sorted `flags`; only servers
with at least one flag appear. MCP flags are `endpoint`, `http-reference`,
`credential-argument`, `credential-binding`, `broad-tools`, `remote-code`,
`unpinned-package`, `host-access` and `destructive-command`. Skill output
has a sorted top-level `flags` list using `broad-tools`, `credential-mention`
and `http-reference`.

## Privacy

Server numbers start at one in JSON input order. Output includes only the
server count, flagged server indices and fixed flag labels: server names,
commands, arguments, URLs, environment and header values, and skill text are
never echoed. JSON output is ASCII-escaped, so input cannot inject terminal
control sequences. Error output is the fixed `{"error":"invalid input"}`.

The server count and flagged indices are still visible and can reveal the
shape of a configuration. Keep reports private, avoid putting secret values
directly on a command line or in shell history, and remember that the input
remains in process memory.

## What triggers review

* MCP JSON requires `mcpServers` with a nonempty command, url or serverUrl per
  entry. Duplicate keys, non-string values where strings are required and
  non-standard `NaN`/`Infinity` constants are rejected. Review endpoint
  declarations (including localhost), HTTP(S) arguments, credential-like
  argument names and nonempty bindings whose env/header name looks
  credential-like, including placeholders. `autoApprove` and `allowedTools`
  lists trigger review for wildcards, shell-like tools or ten or more entries.
  Launch commands are reviewed as command and args together, including common
  `env`, shell `-c` and Windows `cmd /c` wrappers and `--flag value` or
  `--flag=value` forms: `remote-code` flags download-to-exec patterns (pipe,
  process or command substitution, or PowerShell `iex`/`Invoke-Expression`);
  `unpinned-package` flags `npx`/`bunx`/`pnpm dlx`/`yarn dlx`/`uvx`/`pipx run`
  package fetches with no exact version or with a tag/range (exact versions,
  local paths and `npx --no-install` are not flagged); `host-access` flags
  `docker`/`podman run` with `--privileged`, root/home-folder or container-
  socket mounts, or host PID/network mode; `destructive-command` flags recursive
  forced deletion of the root or home folder. These are heuristics with the same
  limits as other flags: they do not prove risk or safety, and they may miss
  obfuscated or non-standard forms.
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

Running `config-audit` is never automatic. The bundled transcript-review skill
and stdio MCP server do not run this check.
