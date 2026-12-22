# Synthetic test fixtures

Every file in this directory is hand-authored synthetic Claude Code JSONL data
for tests and demos. Names, paths, session IDs, and tokens are fake
(`/Users/dev/project/demo`, `evil.example`, `sk-proj-AbCdEf...` style strings).
They are deliberately shaped like the observed Claude Code transcript schema
(`type`, `sessionId`, `cwd`, `message.content` with `tool_use` / `tool_result`
blocks, `timestamp`, `uuid`).

- `claude_code_clean.jsonl` — benign session; expected to produce zero findings.
- `claude_code_suspicious.jsonl` — exercises every rule family, plus one
  intentionally malformed line (line 17) to test warning handling.

Do not replace these with real user transcripts or real credentials.
