# Review skills and MCP configurations offline

This is a separate explicit-input review, not transcript scanning
(`agent-soc scan` or `agent-soc demo`). It reviews named skill or MCP JSON files,
one document on stdin, or a bundled synthetic example with `--example`,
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

### Named files and exit codes

```sh
agent-soc config-audit mcp .mcp.json service/.mcp.json
agent-soc config-audit --fail-on findings skill -- skills/demo/SKILL.md
```

Use `--` before filenames beginning with a dash. Each named file produces
one JSON line in argument order, including the supplied `path` even on error.
For instance, a missing file yields `{"path": "missing", "error": "invalid input"}`.
The audit continues after errors. With no files, stdin and `--example` retain
their single JSON response. Do not combine files with `--example`.

Each document is limited to 256 KiB plus one byte to detect overflow. Named
inputs are opened read-only. Parent directories resolve normally, including
through symlinks. The final component must be a regular file, and cannot be
a symlink or a Windows reparse point. Windows checks reparse points before
opening, so avoid replacing the file during review.

- **0** means all inputs were valid. Findings are informational by default.
- **1** means `--fail-on findings` was set and at least one flag matched.
- **2** means invalid usage or invalid input, including missing, unreadable
  or oversized files. This takes precedence over findings.

### Run before committing

Use the first agent-soc release containing both hook IDs in
`.pre-commit-hooks.yaml` or a later release. Replace the placeholder with
that tag in your repository's `.pre-commit-config.yaml`. Earlier tags
cannot provide these hooks. Before release, use a full commit SHA containing
the manifest.

```yaml
repos:
  - repo: https://github.com/cynkai/agent-soc
    rev: REPLACE_WITH_TAG_OR_FULL_SHA
    hooks:
      - id: agent-soc-mcp
      - id: agent-soc-skill
```

Run `pre-commit install` and then `pre-commit run --all-files` for an initial
check. On commit, [pre-commit](https://pre-commit.com/) passes matching staged
files named `.mcp.json` and `SKILL.md` at any depth. Both hooks enable
`--fail-on findings`. Review each flag before committing. Installing hook
environments may require network access.

Server findings list a 1-based `server` index and sorted `flags`; only servers
with at least one flag appear. MCP flags are `endpoint`, `http-reference`,
`credential-argument`, `credential-binding`, `broad-tools`, `remote-code`,
`unpinned-package`, `host-access` and `destructive-command`. Skill output
has a sorted top-level `flags` list using `broad-tools`, `credential-mention`
and `http-reference`.

## Privacy

Server numbers start at one in JSON input order. Apart from the caller-supplied path, output includes only the
server count, flagged server indices and fixed flag labels: server names,
commands, arguments, URLs, environment and header values, and skill text are
never echoed. JSON output is ASCII-escaped, so input cannot inject terminal
control sequences. Without a path, error output is the fixed `{"error":"invalid input"}`.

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
  Launch checks use the command and its arguments together. Only fixed labels
  are returned. The scanner's remote execution rule maps to `remote-code`,
  including downloads piped to an interpreter or saved and then run.
  Critical recursive deletion findings map to `destructive-command`.
  * `unpinned-package` covers common invocations of `npx`, `npm exec`, `bunx`,
    `pnpm dlx`, `yarn dlx`, `uvx` and `pipx run`. A major version or tag
    can change. Exact three-part versions including prereleases and Git URLs
    with a full 40-digit commit hash count as pinned.
  * `host-access` covers Docker and Podman run options before the image,
    including privileged mode, host PID or network mode, container sockets
    and mounts of root or a whole home directory.
  * Common shell lists, `env` and `sudo` are recognized. Unusual wrappers,
    option combinations and dynamically constructed commands can be missed.
* Skills require `---` front matter. Text matching checks `allowed-tools`
  for shell or wildcard access and the whole file for credential terms and
  HTTP(S) references. Documentation examples can trigger these checks.

## Local configuration review

`agent-soc config-audit local` finds and reviews known local configuration
files for supported agents (Claude Code, Codex, Gemini CLI, OpenCode, and
Cursor) in the current project and, by default, the home folder. It reads
files only, follows no symbolic links, starts no servers, contacts no
endpoints, and writes no files. OpenCode project files (`opencode.json`,
`opencode.jsonc`, `.opencode/opencode.json(c)`) and the global config under
`~/.config/opencode/` (or `$XDG_CONFIG_HOME/opencode/`) are checked for risky
MCP server definitions and broad shell permissions. Cursor project
`.cursor/mcp.json` / `.cursor/cli.json` and home `~/.cursor/mcp.json` /
`$CURSOR_CONFIG_DIR/cli-config.json` (default `~/.cursor/cli-config.json`,
or `$XDG_CONFIG_HOME/cursor/cli-config.json` when `XDG_CONFIG_HOME` is set)
are checked using the same fixed-label checks.

Use `--project-only` to skip the home folder, `--json` for machine-readable
output, and `--fail-on findings` to exit 1 when findings are reported. Exit 2
means incomplete or invalid input.

## Limitations

These are heuristics. They do not validate YAML or full client schemas,
recognize arbitrary secret values, inspect runtime tool inventories, determine
effective permissions or establish exposure. Unknown JSON fields are ignored.
Only the first `allowed-tools` header is reviewed, and any token resembling
shell or wildcard access in it can trigger a flag. Flags and their absence are
review leads, not proof of risk or safety.

Running `config-audit` is never automatic. The bundled transcript-review skill
and stdio MCP server do not run this check.
