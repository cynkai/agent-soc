<!-- Keep this page short: what it is, how to try it, where to read more. Details belong in docs/. -->
# agent-soc

[![CI](https://github.com/cynkai/agent-soc/actions/workflows/ci.yml/badge.svg)](https://github.com/cynkai/agent-soc/actions/workflows/ci.yml)
[![PyPI](https://img.shields.io/pypi/v/agent-soc.svg)](https://pypi.org/project/agent-soc/)
[![Python versions](https://img.shields.io/pypi/pyversions/agent-soc.svg)](https://pypi.org/project/agent-soc/)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](https://github.com/cynkai/agent-soc/blob/main/LICENSE)

**See what your coding agent really did: the commands it ran, the secrets it printed, the data it sent.**

Claude Code, Codex, OpenCode, Gemini CLI and Copilot CLI keep a log of every session on
your computer. agent-soc reads these logs and shows what deserves a second look. It can
also stop a dangerous command before it runs. Nothing leaves your computer, and secrets
are masked in everything it prints.

![The output of agent-soc demo: the agent read .env, uploaded it with curl and deleted a folder](https://github.com/cynkai/agent-soc/raw/refs/heads/main/docs/terminal.svg)

## Try it

```sh
uvx agent-soc demo                          # a made-up session
uvx agent-soc scan --latest                 # your last Claude Code session
uvx agent-soc scan --since 7d --source all  # the last week, all agents
```

Without [uv](https://docs.astral.sh/uv/): `pip install agent-soc`. It needs Python 3.10 or newer.

## What it finds

| | For example |
| --- | --- |
| **Secrets** in output, commands and files | an API key that `env` prints. It knows the key formats of over 70 services |
| **Credentials** that are read | `cat .env`, `cat ~/.ssh/id_ed25519`, browser cookies |
| **Data that leaves** your computer | `curl -F file=@.env https://...`, an upload after `.env` was read |
| **Deletions** | `rm -rf` outside the project, `DROP TABLE`, `terraform destroy` |
| **Downloaded code** that runs at once | `curl ... \| sh` |
| **Checks that are turned off** | `git commit --no-verify`, `--dangerously-skip-permissions`, `ufw disable` |
| **Changes to the agent's own rules** | `.claude/settings.json`, `CLAUDE.md`, CI workflows |
| **Ways in** for somebody else | a remote shell, a tunnel, a new cron job |
| **Orders to the agent** in pages and files | "ignore previous instructions", also when invisible characters split it |

[All 52 rules](https://github.com/cynkai/agent-soc/blob/main/docs/rules.md) with their levels and examples.

**How noisy is it?** In December 2026 all rules ran over the real logs of one developer:
5,027 sessions with 297,264 tool calls. Apart from sessions that work on agent-soc itself,
nothing was critical, and 33 sessions had a finding of high severity.

## Stop a command before it runs

Add this to `~/.claude/settings.json`. Claude Code then asks agent-soc before each call,
which takes about 0.1 seconds, and does not run what is critical:

```json
{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Bash|Write|Edit",
        "hooks": [{ "type": "command", "command": "agent-soc hook --min-severity critical" }]
      }
    ]
  }
}
```

It needs an installed `agent-soc` (`pip install agent-soc` or `uv tool install agent-soc`).
[More about hooks](https://github.com/cynkai/agent-soc/blob/main/docs/hooks.md), also for a
report at the end of each session.

## Where else it helps

- **In CI:** the [GitHub Action](https://github.com/cynkai/agent-soc/blob/main/docs/ci.md)
  fails a pull request whose agent session has serious findings. There is a workflow for
  code scanning too.
- **Before you add an MCP server or a skill:** `agent-soc config-audit mcp .mcp.json`
  [reads its configuration](https://github.com/cynkai/agent-soc/blob/main/docs/config-audit.md)
  without starting it.
- **To show what happened:** `agent-soc replay --latest -o replay.html` makes a timeline for
  the browser, without arguments, paths and chat.
  [Look at an example](https://github.com/cynkai/agent-soc/blob/main/docs/investigate.md).
- **For an overview:** `agent-soc stats --since 2w --source all` counts sessions, calls and
  findings, also as a [page with charts](https://github.com/cynkai/agent-soc/blob/main/docs/stats.md).
- **With your own rules:** [policy files and baselines](https://github.com/cynkai/agent-soc/blob/main/docs/policy.md),
  [custom rules](https://github.com/cynkai/agent-soc/blob/main/docs/custom-rules.md).
- **Inside an agent:** a [Claude Code plugin](https://github.com/cynkai/agent-soc/blob/main/docs/plugin.md)
  and a local [MCP server](https://github.com/cynkai/agent-soc/blob/main/docs/mcp.md).

## What it cannot do

- It looks for patterns. A finding is a lead, not a proof, and no findings do not prove that
  a session was safe.
- It sees what is in the log or in the call. What a program does after it was started, and
  what somebody deleted from a log, stays hidden.
- The hook judges one call at a time and works in Claude Code only.

[All limits](https://github.com/cynkai/agent-soc/blob/main/docs/limitations.md)

## Supported agents

| Agent | Where it looks |
| --- | --- |
| Claude Code | `~/.claude/projects/` |
| Codex | `~/.codex/sessions/`, also `.jsonl.zst` |
| OpenCode | `~/.local/share/opencode/opencode.db` |
| Gemini CLI | `~/.gemini/tmp/` |
| Copilot CLI | `~/.copilot/session-state/` |
| Cline and Roo Code | the storage folder of VS Code |

## More

[Using the command line](https://github.com/cynkai/agent-soc/blob/main/docs/usage.md) ·
[Roadmap](https://github.com/cynkai/agent-soc/blob/main/docs/roadmap.md) ·
[Changelog](https://github.com/cynkai/agent-soc/blob/main/CHANGELOG.md) ·
[Contributing](https://github.com/cynkai/agent-soc/blob/main/CONTRIBUTING.md) ·
[Security](https://github.com/cynkai/agent-soc/blob/main/SECURITY.md) ·
[한국어](https://github.com/cynkai/agent-soc/blob/main/README.ko.md)

MIT license
