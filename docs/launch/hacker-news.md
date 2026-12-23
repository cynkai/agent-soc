# Hacker News (Show HN)

## Submission

- **Title:** `Show HN: agent-soc – Local audit of AI coding-agent transcripts`
- **URL:** `https://github.com/cynkai/agent-soc`

The title must begin with `Show HN`. Keep it plain: no exclamation marks, no
"launch", no superlatives. If you change the title, keep the same shape.

## First comment

Post this as a comment right after submitting, then rewrite it in your own
voice. HN asks for text written by the submitter; do not paste it unchanged.

> Author here. agent-soc is a local-first audit CLI for the transcripts that
> coding agents leave on disk (Claude Code, Codex, OpenCode). I wrote it to
> answer one question about my own sessions without uploading them anywhere:
> did the agent read something sensitive and then try to send it out?
>
> It applies pattern-based rules for secrets in tool output, file writes and
> shell commands, destructive commands, writes outside the workspace,
> permission self-escalation and outbound transfers. Reports are JSON or
> Markdown with masked excerpts and transcript line numbers. The finding I
> care most about is the correlation: when a sensitive read or secret appears
> earlier in the session and an outbound transfer is attempted later,
> POSSIBLE_EXFIL_CHAIN points at both lines. It is a lead, not proof that the
> command ran or that any bytes left.
>
> There is also an offline replay: `agent-soc replay session.jsonl -o
> incident.html` writes one self-contained HTML file with finding jumps and a
> severity filter. The six-call synthetic demo is in the repo, and
> `docs/investigate.md` walks through it without a download.
>
> What it is not: it cannot block anything. Shell analysis is heuristic,
> secret detection is pattern-based, and network findings are command-level.
> A clean report does not mean a session was safe; the README limitations
> section is the honest list.
>
> Python 3.10+, MIT, no telemetry. I would like feedback on false positives
> from real transcripts and on which provider format matters next.

## Notes for the poster

- Be present for several hours after posting. Reply to technical questions,
  concede limitations plainly and do not argue about the premise.
- Do not ask anyone to upvote or comment, and do not repost after a quiet
  start. HN's own guidelines discourage deletion-and-repost.
- Expect at least one "this is just regexes" comment. The honest answer is in
  the README: rules are pattern-based, correlation is order-based, and the
  report is a lead rather than proof.
- If the submission is flagged, do not create a second account or a duplicate
  post. Ask hn@ycombinator.com only if you believe it was a mistake.
