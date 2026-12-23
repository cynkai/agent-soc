# Large-session performance

agent-soc reads whole agent transcripts, so a multi-million-event session is
the interesting stress case. This page records what was measured, what
changed, and what still scales with input.

## Method

- Synthetic Claude Code JSONL from `scripts/bench_sessions.py`: a
  tool-call-heavy worst case (alternating `tool_use` / `tool_result` records
  for Bash, Read, Write and network commands). No local session is read and no
  command is executed.
- 10k, 100k and 1M events (2 events per tool call, so 5k, 50k and 500k calls).
- Peak memory is the `tracemalloc` Python peak per stage; RSS is the process
  high-water mark (`ru_maxrss`) after a parse-only run. Times are wall clock
  and include `tracemalloc` overhead unless noted.
- Machine: macOS arm64, 10 cores, 24 GB RAM, CPython 3.13.12.
- "Before" is the parent commit of the change; "after" is this branch, both
  measured on the same generated transcripts.

## Results

### Parsing (`engine.load_sessions`)

| Events | Calls | Transcript | Before peak | After peak | Before RSS | After RSS |
| --- | --- | --- | --- | --- | --- | --- |
| 10k | 5k | 3.7 MB | 7.0 MB | 6.0 MB | 30.7 MB | 29.5 MB |
| 100k | 50k | 37.6 MB | 71.6 MB | 61.7 MB | 101.0 MB | 90.4 MB |
| 1M | 500k | 378 MB | 712.6 MB | 613.5 MB | 810.4 MB | 703.2 MB |

Parsing peak is 13-14 % smaller at every size (RSS is 4-13 % smaller; the
allocator high-water mark is noisy at small sizes), and parsing time is
unchanged (2.99 s for 1M events without tracing).

### Replay rendering (`replay.render_into`)

| Events | Page size | Before peak | After peak |
| --- | --- | --- | --- |
| 10k | 0.8 MB | 5.5 MB | 2.9 MB |
| 100k | 8.2 MB | 52.9 MB | 22.4 MB |
| 1M | 83.5 MB | 526.1 MB | 144.5 MB |

The remaining after-peak is not the rendered page: this worst-case synthetic
session triggers 1,250 findings per 5,000 calls, so it is mostly Finding
objects plus the bounded spool. A session with fewer findings keeps less.

### Rule evaluation (`rules.run_rules`)

Unchanged by this work, and it dominates wall time at scale: 84.7 s for the
1M-event synthetic session without tracing, against 3.0 s of parsing. The
full scan (parse + rules) therefore takes about 88 s and peaks at about
700 MB for 1M events.

## What changed

1. **Parser retention.** `ToolCall`, `ParsedCall`, `Session`, `Evidence` and
   `Finding` are slotted dataclasses, and each parse reuses one object per
   repeated metadata string (source, path, session id, cwd, tool name). JSON
   decoding otherwise allocates a fresh copy of each on every line.
2. **Bounded replay rendering.** The replay page is written to a bounded
   spooled temporary file instead of being built as a list of rows plus one
   joined string, then copied to the output in fixed-size chunks.
3. **Session streaming in replay.** `engine.iter_sessions` yields one parsed
   session at a time so replay holds only the largest single session, not the
   whole input.

Privacy is unchanged: replay still emits only fixed labels and numeric
metadata, and the spool is an anonymous temporary file.

## Remaining limits

- **Rule evaluation dominates wall time.** Every parsed call is scanned by
  every rule; time grows with calls and with the text in each call.
- **A single session's calls are retained until rules finish.** Streaming
  calls into rule evaluation would change late-update semantics (duplicate
  tool ids, repeated results) that the parser deliberately preserves, so it
  was not attempted here.
- **Replay HTML still grows with events.** The viewer keeps the DOM bounded,
  but the file (and the browser's template copy of every row) scales with the
  session.
- **Per-session file numbering** keeps an entry per distinct file path
  mentioned in a session.
- **RSS includes allocator arenas**, so it is noisier than the tracemalloc
  peak; compare tracemalloc numbers across runs.

## Reproduce

```sh
python scripts/bench_sessions.py --events 100000 --stages parse,rules,replay
python scripts/bench_sessions.py --events 1000000 --stages parse --no-tracemalloc
python -m pytest tests/test_performance.py
```
