# Claude Code plugin

Use Python 3.10+ and a POSIX shell (`sh`). Install the CLI in an environment
on Claude Code's PATH, then run these commands in your terminal.

```sh
python3 -m pip install agent-soc
agent-soc --version
claude plugin marketplace add cynkai/agent-soc
claude plugin install agent-soc@agent-soc-marketplace
```

Start a new Claude Code session. No settings edits are needed. If you already
configured the same hook or server manually, remove the duplicate registration.

- Use `/agent-soc:agent-soc` to ask for an audit with the existing skill.
- At SessionEnd, [the hook](hooks.md) reads the closing session's transcript
  and discovers project and user policies. It reports high and critical
  findings by default. Claude may wait for the audit at shutdown. This is an
  after-the-fact check. It never blocks commands or prevents session exit. To
  stop a call before it runs, add the [PreToolUse hook](hooks.md).
- The [local MCP server](mcp.md) lets Claude list rules and sessions and scan
  selected or recent transcripts. It reads policies and baselines only when
  explicitly requested. Tool results enter Claude's context. Treat even
  masked excerpts as sensitive.

The plugin never downloads the CLI. If it is missing, the hook skips the audit
and prints install instructions on stderr (SessionEnd status 2). The MCP
server exits with instructions on stderr. Check `/mcp` for connection status.
Claude Code remains usable. Fix PATH and restart Claude Code to retry.

To pause all three components, run
`claude plugin disable agent-soc@agent-soc-marketplace`.
To remove the plugin and its catalog, run the following and restart Claude Code.
The Python package stays installed.

```sh
claude plugin uninstall agent-soc@agent-soc-marketplace
claude plugin marketplace remove agent-soc-marketplace
```
