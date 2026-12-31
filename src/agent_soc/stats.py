"""Shareable session statistics. Only emit aggregate values from trusted fields."""

from __future__ import annotations

import json
import os
import sys
from collections import Counter
from contextlib import redirect_stderr, redirect_stdout
from datetime import datetime
from pathlib import Path

from .baseline import apply_baseline, load_baseline
from .catalog import SOURCES, discover_latest, normalize_source, parse_since, parse_until
from .engine import ScanDiagnostics, expand_inputs, iter_sessions
from .models import Severity
from .custom_rules import run_policy_rules
from .outputs import write_reports
from .policy import discover_policy_paths


def add_options(parser):
    # Shared source help can interpolate absolute home directories.
    roots = []
    for action in parser._actions:
        if action.dest.endswith(("_dir", "_db")):
            roots.append(action.dest)
            action.help = "Override the local session location"
    parser.set_defaults(source_roots=roots)
    parser.add_argument(
        "--since", default="7d", help="Modification cutoff (default 7d, or YYYY-MM-DD)"
    )
    parser.add_argument(
        "--until", default=None, help="Upper modification cutoff (duration or YYYY-MM-DD)"
    )
    parser.add_argument("--config", help="Use this policy file")
    parser.add_argument(
        "--no-config", action="store_true", help="Skip policy discovery"
    )
    parser.add_argument("--policy-preset", choices=["default", "relaxed", "strict"])
    parser.add_argument("--baseline", help="Suppress matching findings")
    parser.add_argument("--json", action="store_true", help="Print aggregate JSON")
    parser.add_argument(
        "--html", metavar="FILE", help="Save an offline HTML page (replaces FILE)"
    )


def _counts():
    return dict(
        sessions_scanned=0,
        partial_sessions=0,
        tool_calls_analyzed=0,
        high_or_critical_sessions=0,
        findings=0,
        baseline_suppressed=0,
        by_severity=Counter({level.value: 0 for level in Severity}),
        by_rule=Counter(),
        by_day=Counter(),
    )


def _day(timestamp):
    try:
        return (
            datetime.fromisoformat(timestamp.replace("Z", "+00:00"))
            .astimezone()
            .date()
            .isoformat()
        )
    except (AttributeError, TypeError, ValueError, OverflowError, OSError):
        return "unknown"


def _record(groups, findings, already_high=False):
    high = False
    for severity, rule, day in findings:
        high |= severity in ("critical", "high")
        for group in groups:
            group["findings"] += 1
            group["by_severity"][severity] += 1
            group["by_rule"][rule] += 1
            group["by_day"][day] += 1
    if high and not already_high:
        for group in groups:
            group["high_or_critical_sessions"] += 1
    return high


def collect(args, policy):
    baseline = load_baseline(args.baseline) if args.baseline is not None else None
    cutoff = parse_since(args.since)
    until_ns = parse_until(args.until) if args.until is not None else None
    roots = {key: getattr(args, key) for key in args.source_roots}
    # Render only canonical dates or durations, including for Unicode decimal input.
    since_period = (
        str(int(args.since[:-1])) + args.since[-1]
        if args.since[-1] in "hdw"
        else datetime.fromtimestamp(cutoff // 10**9).date().isoformat()
    )
    until_period = None
    if args.until is not None:
        until_period = (
            str(int(args.until[:-1])) + args.until[-1]
            if args.until[-1] in "hdw"
            else datetime.fromtimestamp(until_ns // 10**9).date().isoformat()
        )
    paths = discover_latest(
        source=normalize_source(args.source), since_ns=cutoff, until_ns=until_ns, **roots
    )
    diagnostics = ScanDiagnostics()
    total = _counts()
    agents = {}
    originals = set()
    pending = []
    for session in iter_sessions(
        expand_inputs(list(map(str, paths))), diagnostics=diagnostics
    ):
        if session.source not in SOURCES:
            raise ValueError
        if session.session_id and not session.parse_warnings:
            originals.add(session.session_id)
        if session.source not in agents:
            agents[session.source] = _counts()
        groups = (total, agents[session.source])
        findings = run_policy_rules([session], policy)
        suppressed = []
        if baseline is not None:
            findings, suppressed = apply_baseline(findings, baseline)
        for group in groups:
            group["sessions_scanned"] += 1
            group["partial_sessions"] += bool(session.parse_warnings)
            group["tool_calls_analyzed"] += len(session.tool_calls)

        # Match run_rules across forks even when discovery yields the child first.
        inherited = {call.session_id for call in session.tool_calls if call.inherited}
        own, copies = [], []
        for finding in findings:
            item = (
                finding.severity.value,
                finding.rule,
                _day(finding.evidence.timestamp),
            )
            parent = finding.evidence.session_id
            if parent in inherited:
                copies.append((parent, item))
            else:
                own.append(item)
        high = _record(groups, own)
        hidden = Counter(f.evidence.session_id for f in suppressed)
        for parent, count in hidden.items():
            if parent not in inherited:
                for group in groups:
                    group["baseline_suppressed"] += count
        inherited_hidden = {
            key: count for key, count in hidden.items() if key in inherited
        }
        if copies or inherited_hidden:
            pending.append((groups, high, copies, inherited_hidden))
    for groups, high, copies, inherited_hidden in pending:
        for group in groups:
            group["baseline_suppressed"] += sum(
                count
                for parent, count in inherited_hidden.items()
                if parent not in originals
            )
        _record(
            groups, (item for parent, item in copies if parent not in originals), high
        )
    end_date = datetime.now().date().isoformat()
    if until_ns is not None:
        end_date = datetime.fromtimestamp(until_ns // 10**9).date().isoformat()
    return dict(
        schema_version=1,
        source=normalize_source(args.source),
        since=since_period,
        until=until_period,
        start_date=datetime.fromtimestamp(cutoff // 10**9).date().isoformat(),
        end_date=end_date,
        skipped_files=diagnostics.skipped_files,
        by_agent=agents,
        **total,
    )


def _save(args, data):
    from .stats_html import render

    # Older transcripts under the same roots are inputs too, just not in this period.
    roots = {key: getattr(args, key) for key in args.source_roots}
    inputs = discover_latest(source=normalize_source(args.source), **roots)
    if args.baseline is not None:
        inputs.append(Path(args.baseline).expanduser())
    if args.config:
        inputs.append(Path(args.config).expanduser())
    elif not args.no_config:
        inputs.extend(discover_policy_paths())
    write_reports(inputs, [(args.html, render(data))])


def _lines(data):
    period = data["since"]
    if data.get("until") is not None:
        period = f"{period} to {data['until']}"
    yield f"Period: {period}  ({data['start_date']} to {data['end_date']}, local)"
    # collect() always supplies the normalized source; "unknown" only covers
    # payloads built without it, without assuming a particular agent.
    yield f"Source: {data.get('source') or 'unknown'}"
    yield f"Skipped files: {data['skipped_files']}"
    if not data["sessions_scanned"]:
        yield "No readable sessions in this period."
        window = "a different --since/--until value" if data.get("until") is not None else "a longer --since value"
        if data.get("source") == "all":
            yield f"Try {window}, or a synthetic audit: agent-soc demo"
        else:
            yield f"Try --source all, {window}, or a synthetic audit: agent-soc demo"
        return
    bar = "#"
    try:
        "█".encode(sys.stdout.encoding or "ascii")
        bar = "█"
    except (UnicodeError, LookupError):
        pass
    sections = [("All sessions", data)]
    if len(data["by_agent"]) > 1:
        sections.extend(sorted(data["by_agent"].items()))
    for name, row in sections:
        yield name
        yield f"  Sessions scanned: {row['sessions_scanned']}  Partial: {row['partial_sessions']}"
        yield f"  Tool calls checked: {row['tool_calls_analyzed']}"
        yield f"  Sessions with high or critical findings: {row['high_or_critical_sessions']}"
        yield f"  Findings: {row['findings']}  Baseline suppressed: {row['baseline_suppressed']}"
        for field, label in (
            ("by_severity", "Severity"),
            ("by_rule", "Rule"),
            ("by_day", "Local day"),
        ):
            counts = row[field]
            if counts:
                yield "  " + label
                peak = max(counts.values())
                if field == "by_severity":
                    keys = [level.value for level in Severity]
                elif field == "by_rule":
                    keys = sorted(counts, key=lambda rule: (-counts[rule], rule))
                else:
                    keys = sorted(counts)
                for key in keys:
                    count = counts[key]
                    chart = (
                        " " + bar * max(1, round(30 * count / peak))
                        if field == "by_day"
                        else ""
                    )
                    yield f"    {key}  {count}{chart}"


def run(parser, argv, load_policy):
    problem = (
        "check options, policy, baseline and input access.\nTry agent-soc stats --help"
    )
    # Argparse, policy diagnostics and parser exceptions can all echo private input.
    with open(os.devnull, "w") as sink, redirect_stderr(sink):
        try:
            args = parser.parse_args(argv)
            with redirect_stdout(sink):
                result = collect(args, load_policy(args))
                if args.html is not None:
                    problem = (
                        "cannot write the HTML file. Choose a writable file "
                        "separate from inputs and configuration."
                    )
                    _save(args, result)
        except SystemExit as exc:
            if exc.code == 0:
                return 0
        except Exception:
            pass
        else:
            if args.json:
                print(json.dumps(result, sort_keys=True))
            elif args.html is not None:
                print("Offline stats page saved. Open the HTML file locally.")
                if result["skipped_files"]:
                    print(f"Skipped files: {result['skipped_files']}")
            else:
                print("\n".join(_lines(result)))
            return int(bool(result["skipped_files"]))
    print(f"agent-soc stats: {problem}", file=sys.stderr)
    return 1
