<!-- Keep this page short: what it is, how to try it, where it is going. Details belong in docs/. -->
# agent-soc

[![CI](https://github.com/cynkai/agent-soc/actions/workflows/ci.yml/badge.svg)](https://github.com/cynkai/agent-soc/actions/workflows/ci.yml)
[![PyPI](https://img.shields.io/pypi/v/agent-soc.svg)](https://pypi.org/project/agent-soc/)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](https://github.com/cynkai/agent-soc/blob/main/LICENSE)

**Your coding agent says "Done". See what it really did.**

Claude Code, Codex, OpenCode, Gemini CLI and Copilot CLI keep a log of every session on
your computer. agent-soc reads these logs and shows the commands that ran, the secrets
that were printed and the data that was sent. It can also stop a dangerous command before
it runs. Nothing leaves your computer, and the secrets it finds are masked in all output.

![The agent said: Done. The build script is fixed. Its log shows more: it read .env, ran curl to upload that file, and ran rm -rf on a folder](https://github.com/cynkai/agent-soc/raw/refs/heads/main/docs/terminal.svg)

## Try it

```sh
# your last week, all agents
uvx agent-soc scan --since 7d --source all

# the made-up session in the picture
uvx agent-soc demo
```

There is no account and nothing to set up: agent-soc finds the logs by itself. Cline and Roo
Code work, too. Without [uv](https://docs.astral.sh/uv/): `pip install agent-soc`. It needs
Python 3.10 or newer.

**It happens.** In December 2026, coding agents printed 7 of the 8 API keys that one developer
had stored, 16 times within nine days. One of them noticed, and its log holds the thought:
*"maybe should mention a key got exposed? No, internal."* None of the answers mentioned it.
agent-soc reports all 16.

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

Add this to `~/.claude/settings.json`. Claude Code then asks agent-soc before each
command and each file change, which takes about 0.1 seconds, and does not run what is critical:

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
[More about hooks](https://github.com/cynkai/agent-soc/blob/main/docs/hooks.md)

## More ways to use it

- **Before you add an MCP server or a skill:** [read its configuration](https://github.com/cynkai/agent-soc/blob/main/docs/config-audit.md) without starting it
- **To show what happened:** [a timeline for the browser](https://github.com/cynkai/agent-soc/blob/main/docs/investigate.md), without paths and chat
- **For an overview:** [counts and charts](https://github.com/cynkai/agent-soc/blob/main/docs/stats.md) of your sessions
- **In CI:** [a GitHub Action](https://github.com/cynkai/agent-soc/blob/main/docs/ci.md) that fails on serious findings
- **With your own rules:** [policy files](https://github.com/cynkai/agent-soc/blob/main/docs/policy.md) and [custom rules](https://github.com/cynkai/agent-soc/blob/main/docs/custom-rules.md)
- **Inside an agent:** [a Claude Code plugin](https://github.com/cynkai/agent-soc/blob/main/docs/plugin.md) and [an MCP server](https://github.com/cynkai/agent-soc/blob/main/docs/mcp.md)

## What it cannot do

- It looks for patterns. A finding is a lead, not a proof, and no findings do not prove that
  a session was safe.
- It sees what is in the log or in the call, not what a program does after it was started.
- It is no sandbox. The hook judges one call at a time and works in Claude Code only.

[All limits](https://github.com/cynkai/agent-soc/blob/main/docs/limitations.md)

## Where this is going

**The goal:** somebody who has never heard of agent-soc runs one command and learns, within
a minute, something true about their own agents that they did not know, and what to do now.

A change is progress if it makes the tool, in this order:

1. **Truer.** Everyday work has no critical finding. One false alarm less is worth more than
   one rule more.
2. **Clearer.** The first screen says in plain words what happened and what to do.
3. **Easier.** The first result needs no account, no setup and no configuration.
4. **More private.** No network code, no telemetry, and every secret is masked.

What comes next, the most important first. The
[roadmap](https://github.com/cynkai/agent-soc/blob/main/docs/roadmap.md) says for each when it is done:

1. **An answer without arguments.** `uvx agent-soc` alone only prints its help today.
2. **What to do about a printed key.** Name the service, the time and the page to revoke it.
3. **Keys in messages.** A key that was pasted into the chat is missed today.
4. **More agents that can be stopped.** The hook works in Claude Code only.
5. **One action, one finding.** Some commands are reported twice.

**Not now:** rules for attacks that nobody has seen in a real session, more report formats,
and anything that needs a server.

**Are you a coding agent?** Take the first open item of the roadmap, not a new idea. Measure
on your own logs before and after, write only the counts into the pull request, and never
commit a log. [How to contribute](https://github.com/cynkai/agent-soc/blob/main/CONTRIBUTING.md)

## More

[Using the command line](https://github.com/cynkai/agent-soc/blob/main/docs/usage.md) ·
[Where each agent keeps its logs](https://github.com/cynkai/agent-soc/blob/main/docs/usage.md#scan-your-local-agent-sessions) ·
[Changelog](https://github.com/cynkai/agent-soc/blob/main/CHANGELOG.md) ·
[Security](https://github.com/cynkai/agent-soc/blob/main/SECURITY.md) ·
[한국어](https://github.com/cynkai/agent-soc/blob/main/README.ko.md)

Did it find something in your logs that you did not know? A star helps others to find it, too.

MIT license
