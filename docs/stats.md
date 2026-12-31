# Session statistics

Run `agent-soc stats` for Claude Code sessions modified in the last seven
days. Use `agent-soc stats --source all --since 2w` to include all supported
agents, or `agent-soc stats --source all --json` for automation. Add `--until`
to set an upper modification cutoff (same syntax as `--since`). The same
source roots as `scan --latest` apply, including `--claude-dir`, `--codex-dir`
and `--opencode-db`. Use `--policy-preset`, `--config`, `--no-config` and
`--baseline` as with `scan`. Findings count only after policy and baseline
filtering. No commands, excerpts, session IDs or input paths are printed. The
`--html` page is self-contained and offline.

Synthetic example on an ASCII terminal

```text
Period: 7d  (2026-01-08 to 2026-01-15, local)
Source: claude-code
Skipped files: 0
All sessions
  Sessions scanned: 3  Partial: 1
  Tool calls checked: 12
  Sessions with high or critical findings: 1
  Findings: 3  Baseline suppressed: 0
  Severity
    critical  0
    high  1
    medium  0
    low  2
    info  0
  Rule
    OUTBOUND_NETWORK  2
    PERMISSION_WIDENING  1
  Local day
    2026-01-14  1 ###############
    2026-01-15  2 ##############################
```

The `Source:` line repeats the selected `--source` value, so saved output stays
attributable when you switch agents or run `--source all`.

Durations use elapsed time. A date like `--since 2026-01-08` starts at local
midnight, inclusive. A date like `--until 2026-01-08` ends at the end of that
local day, inclusive. Discovery checks file modification time and reads whole
files, including all sessions in a selected OpenCode database. The chart
uses local finding timestamps, so older days can appear. Timestamps without
an offset are local. Missing or invalid timestamps count under `unknown`.
Each chart scales its busiest day to 30 characters and omits zero days.
Severity runs from critical to info. Rules appear by descending count,
then alphabetically for ties. When multiple agents have sessions, each gets its own section.

## Offline page

`agent-soc stats --source all --html stats.html` saves the same numbers as
one HTML file. Open it locally.

![Stats page made from synthetic sessions: 20 sessions scanned, 8 with high or critical findings, then findings by severity, by rule, by day and by agent](stats.png)

The page is built only from the JSON values below and fixed labels such as
rule titles. It has no commands, excerpts, session IDs, paths or project
names. It runs no scripts and requests nothing from the network, and its
content security policy blocks both. Dates and counts still show when agents
were used, so check that before you share it.

- A warning at the top says when files were skipped or read only in part.
- The day chart covers exactly the stated period, including days without
  findings. Up to 92 days appear as columns, longer periods as a calendar.
  Findings dated outside the period or without a usable date are counted
  below the chart. "Daily counts" lists every number.
- With several agents, each gets its own severity bars on one shared scale.
- Light, dark and print styles follow the reader's settings.

The same counts and dates give the same bytes. `--html` replaces an existing
file only after the new page is complete, and refuses a transcript, baseline
or policy file that the command reads. It prints a short confirmation instead
of the text summary. With `--json`, it saves the page and prints the
unchanged JSON. If the page cannot be saved, nothing goes to stdout and the
exit status is 1. Skipped files still cause exit 1 after the page is saved.

## JSON version 1

One object contains `schema_version` (1), `source` (normalized source name such
as `claude-code` or `all`), `since` (duration or date), `until` (duration,
date, or null), `start_date` and `end_date` (local YYYY-MM-DD),
`skipped_files` (integer) and `by_agent` (agent name to counts). The following
counts appear both at the top level and in each agent entry.

| Field | Meaning |
| --- | --- |
| sessions_scanned | Parsed sessions, including partial ones |
| partial_sessions | Sessions with at least one parser warning |
| tool_calls_analyzed | Tool calls checked in parsed sessions |
| findings | Active findings |
| baseline_suppressed | Findings matched by the baseline |
| high_or_critical_sessions | Sessions with at least one active high or critical finding |
| by_severity | Integer counts for critical, high, medium, low and info |
| by_rule | Rule names mapped to positive integer counts |
| by_day | Local YYYY-MM-DD or unknown mapped to positive integer counts |

An empty selection returns zero counts, an empty agent map and exit 0.
Partial sessions count toward the totals and can understate activity.
Unreadable discovered files appear in the global skipped count and cause
exit 1. Their session count and agent may be unknown. Invalid options,
policy, baseline or discovery errors also exit 1 with a generic diagnostic
and a pointer to `agent-soc stats --help`.
Findings alone do not change the exit status.

The reader processes one session at a time, keeping discovery metadata and
deferred counts for inherited history. The shared OpenCode parser loads
one database at a time. A local Python 3.13 run of `stats --no-config --json`
over 300 copies of the synthetic suspicious fixture took 1.55 seconds
including startup (4,200 calls, 4,800 findings). Timing varies by machine.
