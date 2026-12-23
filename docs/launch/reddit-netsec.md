# Reddit r/netsec

r/netsec is a security audience with strict submission rules. Frame this as
a tool release with a threat model and an honest evidence model, not as a
product announcement. Check the current rules and required flair first.

## Suggested title

`agent-soc: local transcript auditing for AI coding agents (secrets, destructive commands, exfil correlation)`

## Post body

> **Disclosure:** I wrote agent-soc. Repo: https://github.com/cynkai/agent-soc
> (MIT, Python 3.10+, no telemetry).
>
> Threat model: a coding agent with shell access may read credentials, write
> outside the workspace, change its own permission configuration, or attempt
> an outbound transfer. After the fact, the transcript is often the only
> record. agent-soc parses Claude Code, Codex and OpenCode session records
> locally and evaluates them in order.
>
> What it does:
>
> - 17 pattern-based rules across secret exposure (tool output, file writes,
>   command strings), destructive commands, scope violations,
>   self-escalation and network exfiltration.
> - Correlation: when a sensitive read or secret appears earlier in the
>   session and an outbound transfer is requested later, POSSIBLE_EXFIL_CHAIN
>   is reported with related evidence at both lines.
> - Evidence is line-located and masked. Reports never contain the raw
>   matched credential values, and URL userinfo/query strings are stripped.
> - The offline replay HTML contains only fixed labels, line numbers, tool
>   status and rule guidance: no arguments, paths, tool results or chat.
> - Exit code 2 with `--fail-on high` for CI or hooks, plus a stdio MCP server
>   for agent-invoked audits.
>
> What it is not: prevention, a sandbox or packet capture. Shell parsing is
> heuristic, secret detection is pattern-based, scope is inferred, and
> correlation is order-based within one session. No findings does not mean
> the session was safe.
>
> I would value critique of the evidence model and false-positive reports
> from real transcripts more than stars.

## Notes for the poster

- Follow the current tool-release format, including any required tag or
  weekly window. If the post is removed, ask the moderators once rather than
  reposting.
- Do not claim detection coverage you have not measured. There is no
  benchmark against real attack corpora in this release.
- Expect questions about whether a regex can ever be a "SOC". Answer with
  the evidence model: the report points at lines and masks values; it does
  not claim to be a detection engine with a validation set.
- Keep screenshots out unless they show the current UI. The replay file is
  a better artifact than a stale image.
