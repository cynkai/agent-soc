# X thread

Seven posts, each under 280 characters (counted). X has low organic reach for
new accounts; treat this as a durable thread to pin, not a growth channel.

1. Your coding agent read .env, then tried to curl it somewhere. A diff won't
   show that. agent-soc links the read to the outbound attempt in the same
   session and points at both transcript lines. Local, masked, no network.
   github.com/cynkai/agent-soc

2. It audits Claude Code, Codex and OpenCode transcripts on your machine. No
   telemetry, no upload. Rules cover secrets in output/writes/commands,
   destructive commands, writes outside the workspace, permission
   self-escalation and outbound transfers.

3. The interesting finding is the chain: a sensitive read or secret earlier
   in the session, then an outbound transfer request, produces
   POSSIBLE_EXFIL_CHAIN with related evidence at both lines. It is a lead,
   not proof that bytes left.

4. Evidence is masked. Credential values are redacted in reports, and the
   replay HTML shows only labels, line numbers and fixed rule guidance - no
   arguments, paths, results or chat.

5. agent-soc replay session.jsonl -o incident.html writes one self-contained
   file, so you can share the pattern without sharing the session.

6. Limits, honestly: shell parsing is heuristic, secret detection is
   pattern-based, and it cannot prevent anything. No findings does not mean
   the session was safe.

7. Try the six-call synthetic demo or download the offline player from the
   repo. MIT, Python 3.10+. Feedback wanted on false positives and provider
   formats. github.com/cynkai/agent-soc

## Notes for the poster

- The link is in post 1 and repeated in post 7 as a call to action. Drop the
  second one if you prefer a single-link thread.
- Do not tag large accounts for reach, and do not ask for reposts.
- Alt text for any image: "Offline replay of a synthetic six-call session
  showing a critical finding linked to the earlier sensitive read."
- Quote-tweeting your own thread later with a fix or a write-up is more
  useful than repeating the launch.
