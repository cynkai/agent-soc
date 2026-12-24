# Large-session performance

The current JSONL reader stops at 256 MiB per file or 8 MiB per line
([#45](https://github.com/cynkai/agent-soc/pull/45)). The historical 378 MB
fixture exceeds the file limit. A current single-file run at 1M events will
read only a prefix and cannot reproduce the full workload below.

## Run the current benchmark

```sh
python scripts/bench_sessions.py --events 100000 --stages parse,rules,replay --json
python -m pytest tests/test_performance.py tests/test_bench_sessions.py
```

Check the exit status and `complete` before comparing timings. JSON reports
the target as `requested_events`, the parsed count as `events` (formerly the
target), and the observed call count as `tool_calls`. The generator starts
with one prompt, so the expected call count is floor(events / 2). Any parse
warning or count mismatch, including a short reused fixture in `--dir`,
sets `complete` to false and exits 1. Only a requested parse timing is
retained. Rules and replay are skipped even if parsing was untimed.
The `warnings` array contains loader messages. Counts do not validate fixture
contents, so use a fresh directory for comparisons.

## Historical method (before #45)

- Synthetic Claude Code JSONL from `scripts/bench_sessions.py`: a
  tool-call-heavy worst case (alternating `tool_use` / `tool_result` records
  for Bash, Read, Write and network commands). No local session is read and no
  command is executed.
- 10k, 100k and 1M events (2 events per tool call, so 5k, 50k and 500k calls).
- Peak memory is the `tracemalloc` Python peak per stage; RSS is the process
  high-water mark (`ru_maxrss`) after a parse-only run. Times are wall clock
  and include `tracemalloc` overhead unless noted.
- Machine: macOS arm64, 10 cores, 24 GB RAM, CPython 3.13.12.
- Each comparison used the same generated transcripts before and after
  the parser/replay changes (#38) or the rule changes (#41).
- Rule-evaluation times are one fresh process per run with
  `--no-tracemalloc`, median of three runs; the host also runs other
  development agents, so a single run varies by a few percent.

## Historical results (before #45)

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

| Events | Calls | Before | After | Findings |
| --- | --- | --- | --- | --- |
| 10k | 5k | 0.90 s | 0.21 s | 1,250 |
| 100k | 50k | 8.35 s | 2.16 s | 12,500 |
| 1M | 500k | 84.4 s | 22.1 s | 125,000 |

Rule evaluation is 74-77 % faster and still the largest stage at 1M events
(22.1 s against about 3 s of parsing). The full scan (parse + rules) drops
from about 88 s to about 26 s for 1M events. Peak RSS is unchanged (about 830 MB
for the rules stage at 1M events); the memoization is bounded (fixed-size
caches that skip inputs over 1 KB), so it adds no measurable memory at these
sizes. Finding counts are identical before and after, and a differential
comparison of the emitted findings (rule, severity, excerpt, evidence)
against the parent commit is identical for the 100k synthetic session and
for 3,000 randomized shell commands.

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
4. **Rule evaluation reuse.** A shell command is split and tokenized once per
   evaluation and the result is shared by the per-segment, network and write
   checks instead of each helper redoing it; Git analysis exits early for
   commands that cannot name Git; evidence excerpts are only redacted when a
   finding is emitted; and the pure text helpers (`_split_shell`, `_tokens`,
   `_git_actions`, `_action_context`, `_is_sensitive_read_path`) are memoized
   with fixed-size LRU caches that skip inputs over 1 KB. Quotes and escapes
   still go through `shlex`; unquoted text uses an equivalent C-level split.

Privacy is unchanged: replay still emits only fixed labels and numeric
metadata, and the spool is an anonymous temporary file.

## Remaining limits

- **Rule evaluation is still the largest stage.** Every parsed call is
  scanned by every rule; time grows with calls and with the text in each
  call. The memoization pays off most when commands repeat (common in real
  sessions: `git status`, `ls`, test invocations); a transcript of entirely
  unique commands only gets the within-call reuse.
- **Secret scanning is linear in tool output.** Every credential pattern is
  run over each result text, so very large Read outputs remain the main
  per-event cost.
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
