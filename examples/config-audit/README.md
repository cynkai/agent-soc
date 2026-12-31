# Synthetic configuration-audit examples

These fake files are bundled inputs for the commands in
[`docs/config-audit.md`](../../docs/config-audit.md). They contain only
placeholder values and `.invalid` hosts. Do not install or run them as real
configuration.

- `mcp.json` — three synthetic MCP server entries; server 2 triggers
  `broad-tools`, `credential-binding` and `endpoint`, and server 3 triggers
  `credential-argument` and `http-reference`. Server 1 stays unflagged and is
  omitted from `findings`.
- `SKILL.md` — a fake skill that triggers `broad-tools`,
  `credential-mention` and `http-reference`.
