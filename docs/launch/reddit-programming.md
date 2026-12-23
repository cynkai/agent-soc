# Reddit r/programming

r/programming is a discussion subreddit with self-promotion limits. A bare
link drop is the most likely thing to be removed. Lead with the technical
problem, disclose authorship, and put the link in the body.

## Suggested title

`Auditing AI coding-agent sessions locally: what a diff misses and how to correlate a read with an outbound attempt`

If you submit a link instead of a text post, the title usually has to match
the linked page exactly; in that case use the repository name and drop this
title. Check the current rules before choosing.

## Post body

> **Disclosure:** I wrote agent-soc, the tool this post is about.
> https://github.com/cynkai/agent-soc
>
> The motivating case is small. A transcript shows `curl -F file=@.env
> https://...` at line 5. A diff shows a build-script edit at line 3. Neither
> tells you that line 4 read `.env`. agent-soc parses the transcript, applies
> rules in session order and reports the correlation with both evidence
> lines, while masking the matched secret values.
>
> Implementation notes that may be interesting:
>
> - Parsers are per-provider and defensive: Claude Code JSONL, Codex
>   rollouts (JSONL or JSONL.zst) and OpenCode SQLite databases (opened
>   read-only). Malformed lines become warnings, not crashes.
> - Shell commands are split and tokenized heuristically. Nothing is
>   executed.
> - Reports are JSON (schema 1.0) and Markdown: severity, confidence,
>   transcript path/line/timestamp/tool, masked excerpt, related evidence,
>   remediation and limitations.
> - `replay` renders one self-contained HTML file with finding jumps and a
>   severity filter; it has no subresources.
> - A stdio MCP server exposes the scan/list tools so an agent can audit its
>   own session.
>
> Limits: secret detection is pattern-based, shell analysis is heuristic,
> workspace scope is inferred, and this is post-hoc auditing rather than
> prevention. Correlation does not prove anything was transmitted. The
> README limitations section is deliberately blunt.
>
> What I would like to hear: how people triage these transcripts today, and
> what would make a report actionable instead of noisy.

## Notes for the poster

- Read the sidebar and the current self-promotion policy first. Many
  subreddits remove tool posts from accounts without a participation
  history, regardless of quality.
- Disclose authorship in the first line. Do not write in third person about
  "a tool I found".
- Do not add coupon codes, "please star", or cross-post the same text to
  r/netsec and r/ClaudeAI on the same day.
- Answer criticism in the thread; edit the post with corrections rather than
  deleting it.
