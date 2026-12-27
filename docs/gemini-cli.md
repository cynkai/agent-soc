# Audit Gemini CLI sessions

```sh
agent-soc sessions --source gemini --since 7d
agent-soc scan --latest --source gemini --strict-coverage
agent-soc replay --latest --source gemini --output replay.html
agent-soc scan ./session-example.json
agent-soc scan ./session-example.jsonl
```

The default source remains Claude Code. Use `--source all` to include Gemini
alongside Claude Code, Codex and OpenCode. Use `--gemini-dir PATH` for a
different root, project directory or chats directory. MCP `list_sessions`
and `scan_latest` accept `source="gemini"`, `gemini_dir`, `since` and `until`.
Discovery uses file modification times and reads only metadata. It looks
under `~/.gemini/tmp/<project>/chats/` for `session-*.json` and
`session-*.jsonl`, including nested subagent JSONL recordings under a
parent session ID. Pass renamed recordings directly to scan.

A folder scan ignores a `session-*.json` file that is clearly not a Gemini
recording. It still reports a damaged or oversized recording, and any file
that you name directly.

## Recording formats and limits

The parser follows the [v0.25.0 writer and types](https://github.com/google-gemini/gemini-cli/blob/v0.25.0/packages/core/src/services/chatRecordingService.ts)
(single JSON document with a messages array) and the
[v0.74.1 writer](https://github.com/google-gemini/gemini-cli/blob/v0.74.1/packages/core/src/services/chatRecordingService.ts)
and [record types](https://github.com/google-gemini/gemini-cli/blob/v0.74.1/packages/core/src/services/chatRecordingTypes.ts)
(append-only JSONL). These formats can change.

The audit recovers session and call IDs, recorded times, tool arguments,
status and textual results, including function responses. Success maps to
completed, error and cancellation to failed, and active states to pending.
It joins updates by message and call ID, applies result patches and retains
actions recorded before a rewind or history removal. Replay shows masked
actions in recording order. It does not reconstruct the conversation,
binary attachments, missing output or a separate result time.

Shell commands, reads, writes, replacements, searches and web fetches use
the existing rule inputs. For a fetch prompt the first HTTP(S) URL is
checked. Unknown tools retain their recorded names. Only an explicit
`cwd` identifies the working directory. Project hashes and additional
workspace directories cannot establish it. Supply `--workspace PATH` for
workspace policy checks when appropriate.

Files are opened read-only. The 8 MiB record limit applies to the entire
legacy JSON document or each JSONL line. The file limit is 256 MiB.
Malformed or over-limit input produces coverage warnings. Complete JSONL
records before a truncated tail remain auditable. Use `--strict-coverage`
to fail scans with incomplete coverage.
