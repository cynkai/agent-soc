# Review one configuration offline

Supply UTF-8 on stdin (examples for a POSIX shell):

```sh
python -m agent_soc.config_audit skill < SKILL.md
python -m agent_soc.config_audit mcp < .mcp.json
```

The module reads at most 256 KiB plus one overflow byte. It never discovers
files, resolves environment references, starts servers or contacts endpoints.
Exit 0 returns JSON review flags, including an empty list when nothing matched.
Exit 2 returns a fixed error for missing, oversized or rejected input.
Server numbers start at one in JSON order; names and values stay private.

* MCP JSON requires `mcpServers` with a command, url or serverUrl per entry.
  Review endpoint declarations (including localhost), HTTP(S) arguments,
  credential-like argument names and nonempty env/header bindings, including
  placeholders. `autoApprove` and `allowedTools` lists trigger review for
  wildcards, shell-like tools or ten or more entries.
* Skills require `---` front matter. Text matching checks `allowed-tools`
  for shell or wildcard access and the whole file for credential terms and
  HTTP(S) references. Documentation examples can trigger these checks.

These are heuristics. They do not validate YAML or full client schemas,
recognize arbitrary secret values, inspect runtime tool inventories, determine
effective permissions or establish exposure. The bundled transcript-review
skill and stdio MCP server do not automatically run this check.
