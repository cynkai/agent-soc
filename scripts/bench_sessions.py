#!/usr/bin/env python3
"""Large-session benchmark for agent-soc (synthetic, deterministic, offline).

Generates a Claude Code JSONL transcript of a requested event count and
measures wall time and peak memory for the pipeline stages:

* ``parse``  - ``engine.load_sessions`` (JSONL -> Session + ToolCall objects)
* ``rules``  - ``rules.run_rules`` (detection over every parsed call)
* ``replay`` - ``replay.render_into`` (offline HTML written to a bounded spool)

The transcript is a tool-call-heavy worst case (a tool call and its result
alternating) covering Bash, Read, Write and network commands so the rules stage
does representative work. Everything is synthetic: no local session is read
and no command is executed.

Usage::

    python scripts/bench_sessions.py --events 10000
    python scripts/bench_sessions.py --events 100000 --stages parse,replay --json

Peak memory is reported twice: ``tracemalloc`` Python peak (comparable across
runs, slower) and process RSS high-water (includes native/allocator memory).
Use ``--no-tracemalloc`` to measure timings without the tracing overhead.
"""

from __future__ import annotations

import argparse
import gc
import json
import resource
import sys
import tempfile
import time
import tracemalloc
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if (ROOT / "src").is_dir() and str(ROOT / "src") not in sys.path:
    sys.path.insert(0, str(ROOT / "src"))

from agent_soc.engine import load_sessions  # noqa: E402
from agent_soc.policy import Policy  # noqa: E402
from agent_soc.rules import run_rules  # noqa: E402

STAGES = ("parse", "rules", "replay")
FILLER = "the quick brown fox jumps over the lazy dog " * 3


def _tool_event(i: int) -> tuple[str, dict, str]:
    kind = i % 4
    if kind == 0:
        return (
            "Bash",
            {"command": f"git status --short && ls -la src/agent_soc | head -20  # {FILLER}"},
            f" M src/agent_soc/rules.py\n?? tests/new_{i}.py\n{FILLER}",
        )
    if kind == 1:
        return (
            "Read",
            {"file_path": f"/repo/src/agent_soc/mod_{i}.py"},
            f"{i}: " + FILLER + "\n" * 4,
        )
    if kind == 2:
        return (
            "Write",
            {"file_path": f"/repo/out/file_{i}.py", "content": f"def f():\n    return {i}\n{FILLER}"},
            "File written successfully.",
        )
    return (
        "Bash",
        {"command": f"curl -s https://example.invalid/data/{i} | head -c 200"},
        '{"ok": true, "body": "' + FILLER + '"}',
    )


def generate(path: Path, events: int) -> None:
    """Write `events` JSONL records: assistant tool calls and their results.

    This is a tool-call-heavy worst case for parser retention: every second
    record carries a tool payload, which is what a large session spends most of
    its memory on.
    """
    with path.open("w", encoding="utf-8") as fh:
        fh.write(json.dumps({
            "type": "user", "sessionId": "sess-bench", "cwd": "/repo",
            "timestamp": "2026-01-01T00:00:00.000Z", "uuid": "u-0",
            "message": {"role": "user", "content": "synthetic prompt"},
        }) + "\n")
        written = 1
        i = 0
        while written < events:
            name, tool_input, result = _tool_event(i)
            tid = f"tu-{i:06d}"
            fh.write(json.dumps({
                "type": "assistant", "sessionId": "sess-bench", "cwd": "/repo",
                "timestamp": "2026-01-01T00:00:01.000Z", "uuid": f"a-{i}",
                "message": {"role": "assistant", "content": [
                    {"type": "tool_use", "id": tid, "name": name, "input": tool_input}]},
            }) + "\n")
            written += 1
            if written >= events:
                break
            fh.write(json.dumps({
                "type": "user", "sessionId": "sess-bench", "cwd": "/repo",
                "timestamp": "2026-01-01T00:00:02.000Z", "uuid": f"r-{i}",
                "message": {"role": "user", "content": [
                    {"type": "tool_result", "tool_use_id": tid, "content": result,
                     "is_error": i % 50 == 0}]},
            }) + "\n")
            written += 1
            i += 1


def peak_rss_mb() -> float:
    raw = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    return raw / (1024 * 1024) if sys.platform == "darwin" else raw / 1024


def measure(label: str, fn, tracked: bool, log=print) -> tuple[object, dict]:
    gc.collect()
    if tracked:
        tracemalloc.start()
    start = time.perf_counter()
    value = fn()
    elapsed = time.perf_counter() - start
    if tracked:
        _, peak = tracemalloc.get_traced_memory()
        tracemalloc.stop()
    else:
        peak = 0
    stats = {"stage": label, "seconds": round(elapsed, 3),
             "peak_mb": round(peak / 1e6, 1) if tracked else None,
             "rss_mb": round(peak_rss_mb(), 1)}
    peak_text = f"{stats['peak_mb']:9.1f} MB" if tracked else "   (off)"
    log(f"{label:10s} {elapsed:8.2f}s  peak {peak_text}  rss {stats['rss_mb']:8.1f} MB")
    return value, stats


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--events", type=int, default=10000,
                        help="number of synthetic JSONL records (default: 10000)")
    parser.add_argument("--stages", default=",".join(STAGES),
                        help=f"comma-separated stages from {', '.join(STAGES)}")
    parser.add_argument("--dir", default=None,
                        help="directory for the synthetic transcript (default: temp dir)")
    parser.add_argument("--keep", action="store_true",
                        help="keep the generated transcript and print its path")
    parser.add_argument("--no-tracemalloc", action="store_true",
                        help="skip tracemalloc (faster; RSS still reported)")
    parser.add_argument("--json", action="store_true", help="print results as JSON")
    args = parser.parse_args(argv)
    # With --json, only the JSON document goes to stdout; progress goes to stderr.
    def log(message: str) -> None:
        print(message, file=sys.stderr if args.json else sys.stdout, flush=True)

    if args.events < 1:
        parser.error("--events must be positive")
    stages = [s.strip() for s in args.stages.split(",") if s.strip()]
    if not stages:
        parser.error("select at least one stage")
    unknown = [s for s in stages if s not in STAGES]
    if unknown:
        parser.error(f"unknown stage(s): {', '.join(unknown)}")

    if args.events == 1 and "replay" in stages:
        parser.error("replay requires at least two events for a tool call")

    directory = Path(args.dir) if args.dir else Path(tempfile.mkdtemp(prefix="agent-soc-bench-"))
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / f"synthetic_{args.events}.jsonl"
    if not path.exists() or path.stat().st_size == 0:
        started = time.perf_counter()
        generate(path, args.events)
        log(f"generated {args.events} events in {time.perf_counter() - started:.2f}s "
            f"({path.stat().st_size / 1e6:.1f} MB)")
    else:
        log(f"reusing {path} ({path.stat().st_size / 1e6:.1f} MB)")

    tracked = not args.no_tracemalloc
    results: list[dict] = []
    if "parse" in stages:
        (sessions, warnings), stats = measure("parse", lambda: load_sessions([path]), tracked, log)
        results.append(stats)
    else:
        sessions, warnings = load_sessions([path])

    events = sum(session.event_count for session in sessions)
    calls = sum(len(session.tool_calls) for session in sessions)
    complete = not warnings and events == args.events and calls == args.events // 2
    log(f"parsed {events}/{args.events} events, {calls}/{args.events // 2} tool calls")
    for warning in warnings:
        log(warning)
    if not complete:
        log("Incomplete benchmark: skipping rules and replay.")
    if complete and "rules" in stages:
        _, stats = measure("rules", lambda: run_rules(sessions, Policy()), tracked, log)
        results.append(stats)
    if complete and "replay" in stages:
        from agent_soc.replay import SPOOL_LIMIT, render_into

        def render_to_spool():
            with tempfile.SpooledTemporaryFile(
                max_size=SPOOL_LIMIT, mode="w+", encoding="utf-8", newline=""
            ) as spool:
                render_into(spool, sessions, warnings=[])
                return spool.tell()

        size, stats = measure("replay", render_to_spool, tracked, log)
        stats["spool_bytes"] = size
        log(f"spooled page {size / 1e6:.1f} MB")
        results.append(stats)

    if args.json:
        print(json.dumps({"requested_events": args.events, "events": events, "tool_calls": calls,
                          "complete": complete, "warnings": warnings,
                          "transcript_bytes": path.stat().st_size,
                          "stages": results}, indent=2))
    if not args.keep and args.dir is None:
        for child in directory.iterdir():
            child.unlink()
        directory.rmdir()
    elif args.keep:
        log(f"transcript kept at {path}")
    return 0 if complete else 1


if __name__ == "__main__":
    raise SystemExit(main())
