"""Command-line interface for agent-soc."""

from __future__ import annotations

import argparse
import io
import json
import os
import re
import shutil
import sys
import unicodedata
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from typing import Any, Sequence

from . import TOOL_NAME, __version__
from .baseline import apply_baseline, load_baseline, render_baseline
from .catalog import (
    DEFAULT_CODEX_DIR,
    DEFAULT_COPILOT_DIR,
    DEFAULT_GEMINI_DIR,
    DEFAULT_OPENCODE_DB,
    SOURCES,
    default_cline_dir,
    default_opencode_db,
    list_sessions,
    normalize_source,
    parse_since,
    parse_until,
)
from .outputs import ReportBackupError, write_reports
from .engine import ScanDiagnostics, analyze, default_claude_dir, discover_latest, expand_inputs
from .models import AGENT_LABELS, Severity
from .parsers.bounded import LIMIT_WARNING
from .policy import Policy, load_policy
from .redact import compact_path, mask_credentials
from .key_formats import service_label
from .html_report import report_to_html
from .report import (
    build_coverage,
    build_report,
    build_scan_warnings,
    report_to_csv,
    report_to_json,
    report_to_markdown,
    report_to_junit,
    report_to_sarif,
    rules_as_dicts,
)
from .rules import RULE_INDEX


EXIT_OK = 0
EXIT_ERROR = 1
EXIT_FINDINGS = 2

_SOURCE_LABEL = AGENT_LABELS


def _load_policy(args: argparse.Namespace) -> Policy:
    preset_name = getattr(args, "policy_preset", None)
    config_path = getattr(args, "config", None)
    no_config = bool(getattr(args, "no_config", False))
    if preset_name is None:
        if config_path is not None:
            # Explicit config is a single source; do not merge with discovered files.
            policy = load_policy(config_path)
        elif no_config:
            policy = Policy()
        else:
            from .policy import load_discovered_policies

            policy = load_discovered_policies()
    else:
        from .policy import load_policy_with_preset

        policy = load_policy_with_preset(
            preset_name, config_path=config_path, no_config=no_config
        )
    if getattr(args, "workspace", None):
        policy.workspace = args.workspace
    if getattr(args, "min_severity", None):
        policy.min_severity = Severity.parse(args.min_severity)
    return policy


_TERMINAL_UNSAFE = re.compile(
    r"\x1b\[[0-?]*[ -/]*[@-~]"
    r"|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)?"
    r"|\x1b[@-Z\\-_]"
    r"|[\x00-\x08\x0b-\x1f\x7f-\x9f\ud800-\udfff"
    r"\u200b-\u200f\u2028-\u202e\u2060-\u2069\ufeff]"
)


def _terminal_safe(text: object) -> str:
    """Neutralize terminal/markup control chars in untrusted CLI text."""
    return _TERMINAL_UNSAFE.sub("\ufffd", str(text))


def _display(text: str) -> str:
    """Keep human output readable and safe on a terminal/limited stream."""
    text = _terminal_safe(text)
    encoding = getattr(sys.stdout, "encoding", None)
    if not encoding or text.isascii():
        return text
    if encoding == "utf-8":
        return text
    # Some codecs accept distinct characters as the same bytes (e.g. CP932
    # maps both wave dash and fullwidth tilde to 0x8160).
    rendered = text.encode(encoding, "backslashreplace").decode(encoding)
    if rendered == text:
        return text
    return "".join(
        char if char.isascii() or char.encode(encoding, "backslashreplace").decode(encoding) == char
        else ascii(char)[1:-1]
        for char in text
    )


def _session_row(rec: dict, columns: int | None) -> str:
    # A filename may contain line breaks, terminal controls or bidi overrides.
    path = "".join(
        ascii(c)[1:-1] if unicodedata.category(c) in {"Cc", "Cs", "Zl", "Zp"}
        or unicodedata.bidirectional(c) in {"LRE", "RLE", "LRO", "RLO", "PDF", "LRI", "RLI", "FSI", "PDI"}
        else c for c in rec["transcript"]
    )
    path = _display(path)
    metadata = f"{rec['modified_at']}  {rec['bytes']:>9} B  {rec['source']}"
    row = f"{metadata}  {path}"
    if columns and sum(2 if unicodedata.east_asian_width(c) in "WF" else 1 for c in row) > columns:
        return f"{rec['modified_at']}\n  {rec['bytes']} B  {rec['source']}\n  {path}"
    return row


def _filter_rule_dicts(
    rules: list[dict[str, Any]],
    *,
    category: str | None = None,
    severity: str | None = None,
    search: str | None = None,
    rule_id: str | None = None,
) -> list[dict[str, Any]]:
    out = rules
    if category is not None:
        out = [r for r in out if r["category"] == category]
    if severity is not None:
        out = [r for r in out if r["default_severity"] == severity]
    if search is not None:
        needle = search.casefold()
        out = [
            r for r in out
            if needle in r["id"].casefold()
            or needle in r["title"].casefold()
            or needle in r["description"].casefold()
        ]
    if rule_id is not None:
        needle = rule_id.casefold()
        out = [r for r in out if r["id"].casefold() == needle]
    return out


def _print_rules(
    as_json: bool,
    policy: Policy | None = None,
    *,
    category: str | None = None,
    severity: str | None = None,
    search: str | None = None,
    rule_id: str | None = None,
) -> list[dict[str, Any]]:
    custom = () if policy is None else policy.custom_rules
    all_rules = rules_as_dicts(custom)
    if rule_id is not None:
        # ``--id`` is an exact lookup rather than another narrowing filter: it
        # must return the named rule even when --category/--severity/--search
        # would exclude it, otherwise an existing rule is reported as missing.
        rules = _filter_rule_dicts(all_rules, rule_id=rule_id)
    else:
        rules = _filter_rule_dicts(
            all_rules, category=category, severity=severity, search=search,
        )
    if rule_id is not None and not rules:
        # Rule not found: keep JSON output machine-readable, let _cmd_rules set exit code.
        if as_json:
            print(json.dumps([], indent=2, ensure_ascii=False))
        return rules
    if as_json:
        print(json.dumps(rules, indent=2, ensure_ascii=False))
    else:
        label = "rules" if custom else "built-in rules"
        print(_display(f"{TOOL_NAME} {__version__} — {label}\n"))
        filtered = any(value is not None for value in (category, severity, search, rule_id))
        if not rules and filtered:
            print(_display("No rules match the selected filters."))
            print(_display("Try a different --category, --severity, or --search value, or run without filters."))
            print()
        for r in rules:
            print(_display(f"{r['id']}  [{r['default_severity']}]  ({r['category']})"))
            print(_display(f"  {r['description']}"))
            print(_display(f"  limitation: {r['limitations']}"))
            print()
    return rules


def _cmd_rules(args: argparse.Namespace) -> int:
    policy = _load_policy(args)
    rule_id = getattr(args, "id", None)
    rules = _print_rules(
        args.json,
        policy,
        category=getattr(args, "category", None),
        severity=getattr(args, "severity", None),
        search=getattr(args, "search", None),
        rule_id=rule_id,
    )
    if rule_id is not None and not rules:
        # rule_id was specified but no rules matched the exact ID
        print(f"agent-soc: rule {rule_id!r} not found", file=sys.stderr)
        return EXIT_ERROR
    return EXIT_OK


def _human_report(report: dict[str, Any], chosen: str | None = None) -> str:
    """Return the report as text in a terminal, and as Markdown for files and pipes."""
    terminal = sys.stdout.isatty()
    if chosen != "text" and (chosen is not None or not terminal):
        return _display(report_to_markdown(report))
    from .text_report import report_to_text

    # Colors need a terminal that knows them: https://no-color.org
    color = terminal and "NO_COLOR" not in os.environ and os.environ.get("TERM") != "dumb"
    if os.name == "nt" and "WT_SESSION" not in os.environ:
        color = False
    text = report_to_text(report, width=shutil.get_terminal_size().columns if terminal else 80)
    if not color or _display(text) != text:
        return _display(text)
    return report_to_text(report, width=shutil.get_terminal_size().columns, color=True)


def _cmd_demo(args: argparse.Namespace) -> int:
    from .replay import demo, replay
    from .rules import run_rules

    sessions = [demo()]
    report = build_report(
        sessions,
        run_rules(sessions, Policy()),
        warnings=[],
        coverage=_coverage(sessions),
    )
    fmt = args.format
    machine = fmt in {"json", "sarif", "junit", "html", "csv"}
    if not machine:
        print("Synthetic demo: a made-up session. No local sessions are read, and no command runs.\n")
    if fmt == "json":
        print(report_to_json(report), end="")
    elif fmt == "sarif":
        print(report_to_sarif(report), end="")
    elif fmt == "junit":
        print(report_to_junit(report), end="")
    elif fmt == "html":
        print(report_to_html(report), end="")
    elif fmt == "csv":
        print(report_to_csv(report), end="")
    else:
        print(_human_report(report, fmt))
    if not machine:
        print("Your own sessions:  agent-soc scan --latest --source all")
    if args.output is not None:
        if machine:
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = replay(args)
            msg = buf.getvalue()
            if msg:
                print(msg, file=sys.stderr, end="")
            return rc
        return replay(args)
    if not machine:
        print("As a timeline:      agent-soc demo -o replay.html")
    return EXIT_OK


def _cmd_replay(args: argparse.Namespace) -> int:
    from .replay import replay

    if args.since is not None and not args.latest:
        print("agent-soc: --since can only be used with --latest", file=sys.stderr)
        return EXIT_ERROR
    if args.until is not None and not args.latest:
        print("agent-soc: --until can only be used with --latest", file=sys.stderr)
        return EXIT_ERROR
    if args.latest:
        source = normalize_source(args.source)
        args.source = source
        since_ns: int | None = None
        if args.since is not None:
            try:
                since_ns = parse_since(args.since)
            except ValueError:
                print("agent-soc: invalid --since value; use a duration like 24h, 7d, 2w or a date like 2026-12-20", file=sys.stderr)
                return EXIT_ERROR
        until_ns: int | None = None
        if args.until is not None:
            try:
                until_ns = parse_until(args.until)
            except ValueError:
                print("agent-soc: invalid --until value; use a duration like 24h, 7d, 2w or a date like 2026-12-20", file=sys.stderr)
                return EXIT_ERROR
        latest = discover_latest(
            source=source,
            claude_dir=args.claude_dir,
            codex_dir=args.codex_dir,
            gemini_dir=args.gemini_dir,
            copilot_dir=args.copilot_dir,
            cline_dir=args.cline_dir,
            opencode_db=args.opencode_db,
            since_ns=since_ns,
            until_ns=until_ns,
        )
        if not latest:
            if since_ns is not None or until_ns is not None:
                hint = "Try a longer --since value." if since_ns is not None and until_ns is None else "Try a different --since/--until value."
                message = (
                    f"no {_SOURCE_LABEL[source]} transcripts modified in that period. "
                    + hint
                )
            else:
                message = (
                    f"no {_SOURCE_LABEL[source]} transcripts found. "
                    + _source_hint(source)
                    + " Try: agent-soc demo"
                )
            print(f"agent-soc: {message}", file=sys.stderr)
            return EXIT_ERROR
        args.transcript = str(latest[0])
        args.demo = False
    if not args.demo:
        try:
            args.policy = _load_policy(args)
        except (ValueError, OSError) as exc:
            print(f"agent-soc: config error: {_terminal_safe(exc)}", file=sys.stderr)
            return EXIT_ERROR
    return replay(args)


def _source_hint(source: str) -> str:
    flags = {"claude-code": "--claude-dir", "codex": "--codex-dir", "opencode": "--opencode-db",
             "gemini": "--gemini-dir", "copilot": "--copilot-dir", "cline": "--cline-dir"}
    options = ", ".join(flags.values()) if source == "all" else flags[source]
    return f"Check {options} and read permissions, or try --source all." if source != "all" else (
        f"Check {options} and read permissions."
    )


def _cmd_sessions(args: argparse.Namespace) -> int:
    if args.limit <= 0:
        print("agent-soc: --limit requires a positive count", file=sys.stderr)
        return EXIT_ERROR
    since_ns: int | None = None
    if args.since is not None:
        try:
            since_ns = parse_since(args.since)
        except ValueError:
            print("agent-soc: invalid --since value; use a duration like 24h, 7d, 2w or a date like 2026-12-20", file=sys.stderr)
            return EXIT_ERROR
    until_ns: int | None = None
    if args.until is not None:
        try:
            until_ns = parse_until(args.until)
        except ValueError:
            print("agent-soc: invalid --until value; use a duration like 24h, 7d, 2w or a date like 2026-12-20", file=sys.stderr)
            return EXIT_ERROR
    args.source = normalize_source(args.source)
    claude_dir = Path(os.path.expanduser(args.claude_dir or str(default_claude_dir())))
    records = list_sessions(
        claude_dir,
        source=args.source,
        codex_dir=str(args.codex_dir),
        gemini_dir=str(args.gemini_dir),
        copilot_dir=str(args.copilot_dir),
        cline_dir=str(args.cline_dir) if args.cline_dir is not None else None,
        opencode_db=str(args.opencode_db) if args.opencode_db is not None else None,
        search=args.search,
        limit=args.limit,
        since_ns=since_ns,
        until_ns=until_ns,
    )
    if args.json:
        data: dict = {"sessions": records}
        if args.source in ("claude-code", "all"):
            data["claude_dir"] = mask_credentials(compact_path(str(claude_dir)))
        if args.source in ("codex", "all"):
            data["codex_dir"] = mask_credentials(
                compact_path(os.path.expanduser(str(args.codex_dir)))
            )
        if args.source in ("gemini", "all"):
            data["gemini_dir"] = mask_credentials(
                compact_path(os.path.expanduser(str(args.gemini_dir)))
            )
        if args.source in ("copilot", "all"):
            data["copilot_dir"] = mask_credentials(
                compact_path(os.path.expanduser(str(args.copilot_dir)))
            )
        if args.source in ("cline", "all"):
            data["cline_dir"] = mask_credentials(
                compact_path(os.path.expanduser(str(args.cline_dir or default_cline_dir())))
            )
        if args.source in ("opencode", "all"):
            data["opencode_db"] = mask_credentials(
                compact_path(
                    os.path.expanduser(
                        str(args.opencode_db)
                        if args.opencode_db is not None
                        else str(default_opencode_db())
                    )
                )
            )
        print(json.dumps(data, indent=2))
        if not records and (since_ns is not None or until_ns is not None):
            hint = "Try a longer --since value." if since_ns is not None and until_ns is None else "Try a different --since/--until value."
            print(
                f"agent-soc: no {_SOURCE_LABEL[args.source]} transcripts modified in that period. "
                + hint,
                file=sys.stderr,
            )
            return EXIT_ERROR
        return EXIT_OK
    if not records:
        if since_ns is not None or until_ns is not None:
            hint = "Try a longer --since value." if since_ns is not None and until_ns is None else "Try a different --since/--until value."
            print(
                f"agent-soc: no {_SOURCE_LABEL[args.source]} transcripts modified in that period. "
                + hint,
                file=sys.stderr,
            )
            return EXIT_ERROR
        print(f"No {_SOURCE_LABEL[args.source]} transcripts found.")
        print("Try a synthetic audit: agent-soc demo")
        print("Clear --search and retry." if args.search else _source_hint(args.source))
        return EXIT_OK
    print(f"{_SOURCE_LABEL[args.source]} transcripts (metadata only):")
    columns = shutil.get_terminal_size().columns if sys.stdout.isatty() else None
    for rec in records:
        print(_session_row(rec, columns))
    if len(records) == args.limit:
        noun = "session" if len(records) == 1 else "sessions"
        print(f"\nShowing first {len(records)} {noun}. Use --limit to show more.")
    print('\nScan a trusted file: agent-soc scan "PATH" (replace PATH with its full path).')
    print("Scanning a database includes all its sessions. Keep reports private.")
    return EXIT_OK


def _coverage(sessions=(), skipped=0, partial=False) -> dict:
    return build_coverage(list(sessions), skipped_files=skipped, partial_records=partial)


def _counts(coverage, findings=()) -> dict:
    return {
        **coverage,
        "findings": len(findings),
        "by_severity": {
            level.value: sum(f.severity == level for f in findings) for level in Severity
        },
    }


def _summary(parser, argv):
    # Keep argparse errors, config diagnostics and unexpected exceptions private.
    counts = _counts(_coverage())
    code = EXIT_ERROR
    with open(os.devnull, "w", encoding="utf-8") as sink, redirect_stdout(sink), redirect_stderr(sink):
        try:
            args = parser.parse_args(argv)
            has_output_path = bool(
                args.json_out
                or args.md_out
                or getattr(args, "sarif_out", None)
                or getattr(args, "junit_out", None)
                or getattr(args, "html_out", None)
                or getattr(args, "csv_out", None)
                or getattr(args, "write_baseline", None)
            )
            if args.summary and not (has_output_path or args.quiet):
                code = _cmd_scan(args)
                counts = getattr(args, "counts", counts)
        except (SystemExit, Exception):
            pass
    print(json.dumps(counts))
    return code


def _cmd_scan(args: argparse.Namespace) -> int:
    try:
        policy = _load_policy(args)
    except (FileNotFoundError, ValueError, OSError) as exc:
        print(f"agent-soc: config error: {_terminal_safe(exc)}", file=sys.stderr)
        return EXIT_ERROR

    baseline_fingerprints: set[str] | None = None
    if args.baseline is not None:
        try:
            baseline_fingerprints = load_baseline(args.baseline)
        except (FileNotFoundError, ValueError, OSError, json.JSONDecodeError) as exc:
            print(f"agent-soc: baseline error: {_terminal_safe(exc)}", file=sys.stderr)
            return EXIT_ERROR

    # Stabilize explicit roots before deduplication, preserving newest-first --latest.
    input_paths: list[str] = sorted(args.paths or [])
    pre_scan_warnings: list[str] = []
    since_ns: int | None = None
    if args.since is not None:
        try:
            since_ns = parse_since(args.since)
        except ValueError:
            print("agent-soc: invalid --since value; use a duration like 24h, 7d, 2w or a date like 2026-12-20", file=sys.stderr)
            return EXIT_ERROR
        if input_paths:
            print("agent-soc: --since cannot be used with explicit transcript paths", file=sys.stderr)
            return EXIT_ERROR
    until_ns: int | None = None
    if args.until is not None:
        try:
            until_ns = parse_until(args.until)
        except ValueError:
            print("agent-soc: invalid --until value; use a duration like 24h, 7d, 2w or a date like 2026-12-20", file=sys.stderr)
            return EXIT_ERROR
        if input_paths:
            print("agent-soc: --until cannot be used with explicit transcript paths", file=sys.stderr)
            return EXIT_ERROR

    if args.latest is not None or since_ns is not None or until_ns is not None:
        source = normalize_source(args.source)
        args.source = source
        if args.latest is not None:
            count = args.latest
            if count <= 0:
                print("agent-soc: --latest requires a positive count", file=sys.stderr)
                return EXIT_ERROR
        else:
            count = None
        latest = discover_latest(
            source=source,
            claude_dir=args.claude_dir,
            codex_dir=args.codex_dir,
            gemini_dir=args.gemini_dir,
            copilot_dir=args.copilot_dir,
            cline_dir=args.cline_dir,
            opencode_db=args.opencode_db,
            since_ns=since_ns,
            until_ns=until_ns,
        )
        if count is not None:
            latest = latest[:count]
        if not latest:
            if since_ns is not None or until_ns is not None:
                hint = "Try a longer --since value." if since_ns is not None and until_ns is None else "Try a different --since/--until value."
                message = (
                    f"no {_SOURCE_LABEL[source]} transcripts modified in that period. "
                    + hint
                )
            else:
                message = (
                    f"no {_SOURCE_LABEL[source]} transcripts found. "
                    + _source_hint(source) + " Try a synthetic audit: agent-soc demo"
                )
            if input_paths:
                pre_scan_warnings.append(message)
            else:
                print(f"agent-soc: {message}", file=sys.stderr)
                return EXIT_ERROR
        else:
            input_paths.extend(str(p) for p in latest)

    if not input_paths:
        print(
            "agent-soc: provide at least one transcript path or --latest", file=sys.stderr
        )
        return EXIT_ERROR

    try:
        files = expand_inputs(input_paths)
    except OSError:
        print("agent-soc: missing or unreadable input, or empty directory. "
              "Check the path or run agent-soc sessions --source all.", file=sys.stderr)
        return EXIT_ERROR

    if len(files) > 20 and sys.stderr.isatty():
        print(f"Reading {len(files):,} files ...", file=sys.stderr)
    diagnostics = ScanDiagnostics()
    sessions, findings, _ = analyze(
        files, policy, diagnostics=diagnostics, keep_outputs=False
    )
    all_findings = list(findings)
    
    # --rule filtering: only keep findings matching specified rule IDs
    rule_ids = args.rule if args.rule else []
    if rule_ids:
        # Flatten comma-separated values within each --rule arg
        flat_rule_ids: list[str] = []
        for rule_arg in rule_ids:
            for rid in rule_arg.split(","):
                rid = rid.strip()
                if rid:
                    flat_rule_ids.append(rid)
        
        # Validate all rule IDs exist
        unknown_ids = [rid for rid in flat_rule_ids if rid not in RULE_INDEX]
        if unknown_ids:
            print(
                f"agent-soc: rule {unknown_ids[0]!r} not found. Use `agent-soc rules` to see available rules.",
                file=sys.stderr,
            )
            return EXIT_ERROR
        
        # Deduplicate and filter findings and all_findings
        filter_set = set(flat_rule_ids)
        findings = [f for f in findings if f.rule in filter_set]
        all_findings = [f for f in all_findings if f.rule in filter_set]
    
    # --exclude-rule filtering: exclude findings matching specified rule IDs
    exclude_rule_ids = args.exclude_rule if args.exclude_rule else []
    if exclude_rule_ids:
        # Flatten comma-separated values within each --exclude-rule arg
        flat_exclude_rule_ids: list[str] = []
        for rule_arg in exclude_rule_ids:
            for rid in rule_arg.split(","):
                rid = rid.strip()
                if rid:
                    flat_exclude_rule_ids.append(rid)
        
        # Validate all rule IDs exist
        unknown_ids = [rid for rid in flat_exclude_rule_ids if rid not in RULE_INDEX]
        if unknown_ids:
            print(
                f"agent-soc: rule {unknown_ids[0]!r} not found. Use `agent-soc rules` to see available rules.",
                file=sys.stderr,
            )
            return EXIT_ERROR
        
        # Apply exclusion: remove findings matching excluded rule IDs
        # When used with --rule, --rule narrows first, then --exclude-rule removes matching findings
        # When used without --rule, --exclude-rule excludes from all findings
        exclude_set = set(flat_exclude_rule_ids)
        findings = [f for f in findings if f.rule not in exclude_set]
        all_findings = [f for f in all_findings if f.rule not in exclude_set]
    
    suppressed_findings = []
    if baseline_fingerprints is not None:
        findings, suppressed_findings = apply_baseline(findings, baseline_fingerprints)
    coverage = _coverage(sessions, diagnostics.skipped_files, diagnostics.partial_records)
    if args.summary:
        args.counts = _counts(coverage, findings)
        if baseline_fingerprints is not None and sessions:
            args.counts["baseline_suppressed"] = len(suppressed_findings)
        if diagnostics.read_limit:
            args.counts["read_limit"] = True
        return _scan_exit(args, findings, coverage)
    if not sessions:
        for warning in pre_scan_warnings:
            print(f"agent-soc: warning: {warning}", file=sys.stderr)
        if diagnostics.read_limit:
            print(LIMIT_WARNING + " exceeded.", file=sys.stderr)
        print("agent-soc: no supported transcripts could be parsed", file=sys.stderr)
        print("Check for empty or malformed input. Use readable Claude Code or Codex "
              "JSONL (.jsonl or .jsonl.zst), Gemini CLI JSON or JSONL, "
              "Copilot CLI events.jsonl, or an OpenCode SQLite database "
              "with session and part tables.", file=sys.stderr)
        return EXIT_ERROR

    # Parser diagnostics can contain private paths and database error text.
    warnings = build_scan_warnings(
        pre_scan_warnings,
        skipped_files=diagnostics.skipped_files,
        partial_records=diagnostics.partial_records,
        read_limit=diagnostics.read_limit,
        sessions_without_tool_calls=coverage["sessions_without_tool_calls"],
    )
    if suppressed_findings:
        warnings.append(
            f"Suppressed {len(suppressed_findings)} finding(s) matched the baseline."
        )
    report = build_report(
        sessions,
        findings,
        warnings=warnings,
        coverage=coverage,
        baseline_suppressed=len(suppressed_findings) if baseline_fingerprints is not None else None,
    )

    md = report_to_markdown(report)
    js = report_to_json(report)
    sarif = report_to_sarif(report) if (args.format == "sarif" or args.sarif_out is not None) else None
    junit = report_to_junit(report) if (args.format == "junit" or args.junit_out is not None) else None
    html = report_to_html(report) if (args.format == "html" or getattr(args, "html_out", None) is not None) else None
    csv = report_to_csv(report) if (args.format == "csv" or getattr(args, "csv_out", None) is not None) else None

    if any(path is not None for path in (args.json_out, args.md_out, args.sarif_out, args.junit_out, getattr(args, "html_out", None), getattr(args, "csv_out", None), args.write_baseline)):
        try:
            inputs = list(files)
            if args.baseline is not None:
                inputs.append(Path(args.baseline).expanduser())
            if args.config:
                inputs.append(Path(args.config).expanduser())
            elif not args.no_config:
                from .policy import discover_policy_paths

                inputs.extend(discover_policy_paths())
            outputs = [(args.json_out, js), (args.md_out, md)]
            if args.sarif_out is not None:
                assert sarif is not None
                outputs.append((args.sarif_out, sarif))
            if args.junit_out is not None:
                assert junit is not None
                outputs.append((args.junit_out, junit))
            if getattr(args, "html_out", None) is not None:
                assert html is not None
                outputs.append((args.html_out, html))
            if getattr(args, "csv_out", None) is not None:
                assert csv is not None
                outputs.append((args.csv_out, csv))
            if args.write_baseline is not None:
                outputs.append((args.write_baseline, render_baseline(all_findings)))
            write_reports(inputs, outputs)
        except ReportBackupError:
            print("agent-soc: cannot create a hard link for report rollback. "
                  "Use new output paths or write one file per scan.", file=sys.stderr)
            return EXIT_ERROR
        except (OSError, ValueError, RuntimeError):
            kind = "baseline or reports" if args.write_baseline is not None else "reports"
            print(f"agent-soc: cannot write {kind}. Choose distinct writable files "
                  "separate from inputs and configuration.", file=sys.stderr)
            return EXIT_ERROR
    if not args.quiet:
        if args.format == "json":
            # Use JSON escapes (including surrogate pairs) on legacy pipes.
            if not js.isascii() and getattr(sys.stdout, "encoding", None) != "utf-8":
                js = json.dumps(json.loads(js), indent=2) + "\n"
            sys.stdout.write(js)
        elif args.format == "sarif":
            out = sarif or report_to_sarif(report)
            if not out.isascii() and getattr(sys.stdout, "encoding", None) != "utf-8":
                out = json.dumps(json.loads(out), indent=2) + "\n"
            sys.stdout.write(out)
        elif args.format == "junit":
            out = junit or report_to_junit(report)
            if not out.isascii() and getattr(sys.stdout, "encoding", None) != "utf-8":
                out = out.encode("ascii", "xmlcharrefreplace").decode("ascii")
            sys.stdout.write(out)
        elif args.format == "html":
            out = html or report_to_html(report)
            sys.stdout.write(out)
        elif args.format == "csv":
            out = csv or report_to_csv(report)
            sys.stdout.write(out)
        else:
            sys.stdout.write(_human_report(report, args.format))

    for warning in warnings:
        print(f"agent-soc: warning: {warning}", file=sys.stderr)

    return _scan_exit(args, findings, coverage)


def _scan_exit(args, findings, coverage):
    if args.fail_on and args.fail_on != "none":
        threshold = Severity.parse(args.fail_on)
        if any(f.severity.rank >= threshold.rank for f in findings):
            return EXIT_FINDINGS
    if not coverage["sessions"] or coverage["skipped_files"]:
        return EXIT_ERROR
    if args.strict_coverage and coverage["incomplete"]:
        return EXIT_ERROR
    return EXIT_OK


def _cmd_mcp(args: argparse.Namespace) -> int:
    from io import TextIOWrapper

    from .mcp_server import serve

    # MCP uses UTF-8 JSON lines regardless of the inherited console encoding.
    if isinstance(sys.stdin, TextIOWrapper):
        sys.stdin.reconfigure(encoding="utf-8", errors="surrogateescape")
    if isinstance(sys.stdout, TextIOWrapper):
        sys.stdout.reconfigure(encoding="utf-8", newline="\n")
    serve()
    return EXIT_OK


def _cmd_config_audit(args: argparse.Namespace) -> int:
    from .config_audit import run_audit

    return run_audit(args)


def _cmd_completion(args: argparse.Namespace) -> int:
    from .completion import completion_for

    sys.stdout.write(completion_for(args.shell))
    return EXIT_OK


def _cmd_hook(args: argparse.Namespace) -> int:
    from .hook import run_hook

    return run_hook(
        min_severity=args.min_severity,
        baseline=args.baseline,
        policy_preset=getattr(args, "policy_preset", None),
        config=getattr(args, "config", None),
        no_config=bool(getattr(args, "no_config", False)),
    )


def _add_source_root_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--source",
        choices=(*SOURCES, "claude", "claude_code", "open-code", "open_code"),
        default="claude-code",
        help=(
            "transcript source used when discovering local sessions; "
            "'all' includes every supported agent (default: claude-code)"
        ),
    )
    parser.add_argument(
        "--claude-dir",
        default=None,
        help="Claude Code projects directory (default: ~/.claude/projects)",
    )
    parser.add_argument(
        "--codex-dir",
        default=DEFAULT_CODEX_DIR,
        type=Path,
        help=f"Codex sessions directory (default: {DEFAULT_CODEX_DIR})",
    )
    parser.add_argument(
        "--gemini-dir",
        default=DEFAULT_GEMINI_DIR,
        type=Path,
        help=f"Gemini CLI sessions directory (default: {DEFAULT_GEMINI_DIR})",
    )
    parser.add_argument(
        "--copilot-dir",
        default=DEFAULT_COPILOT_DIR,
        type=Path,
        help=f"Copilot CLI sessions directory (default: {DEFAULT_COPILOT_DIR})",
    )
    parser.add_argument(
        "--cline-dir",
        default=None,
        type=Path,
        help=(
            "Code globalStorage directory for Cline/Roo transcripts (default: "
            f"{default_cline_dir()})"
        ),
    )
    parser.add_argument(
        "--opencode-db",
        default=None,
        type=Path,
        help=(
            "OpenCode SQLite DB file or backup directory containing "
            f"*.db/*.sqlite/*.sqlite3 (default: {DEFAULT_OPENCODE_DB}, or "
            "$XDG_DATA_HOME/opencode/opencode.db when present)"
        ),
    )


class _Parser(argparse.ArgumentParser):
    def error(self, message: str) -> None:
        self.exit(2, f"{self.format_usage()}{self.prog}: error: {_terminal_safe(message)}\n")


def build_parser() -> argparse.ArgumentParser:
    parser = _Parser(
        prog=TOOL_NAME,
        description=(
            "Local-first security audit for AI coding agent transcripts. "
            "Reads Claude Code, Codex, OpenCode, Gemini CLI, Copilot CLI, and Cline/Roo Code sessions, reports evidence with masked excerpts, "
            "and never sends data over the network."
        ),
        epilog="First run? Try agent-soc demo without any local sessions.",
    )
    parser.add_argument(
        "--version", action="version", version=f"{TOOL_NAME} {__version__}"
    )
    sub = parser.add_subparsers(dest="command")
    replay_help = "Save an offline HTML replay (new file only, requires hard links)"
    sample = sub.add_parser(
        "demo", help="Try a synthetic audit without local sessions",
        description="Audit bundled synthetic events offline. No local sessions are read "
                    "and no sample commands are executed.",
    )
    sample.add_argument("-o", "--output", metavar="FILE",
                        help=replay_help)
    sample.add_argument(
        "--format",
        choices=["text", "md", "json", "sarif", "junit", "html", "csv"],
        default=None,
        help="report format (default: text in a terminal, md for files and pipes)",
    )
    sample.set_defaults(func=_cmd_demo, demo=True)

    player = sub.add_parser("replay", help="Create a private offline HTML timeline")
    source = player.add_mutually_exclusive_group(required=True)
    source.add_argument("transcript", nargs="?")
    source.add_argument("--demo", action="store_true", help="Use synthetic events")
    source.add_argument(
        "--latest",
        action="store_true",
        help="replay the newest transcript (default source: claude-code)",
    )
    _add_source_root_args(player)
    player.add_argument("-o", "--output", default="replay.html", help=replay_help)
    player.add_argument(
        "--since",
        default=None,
        metavar="WHEN",
        help=(
            "with --latest, only consider transcripts whose file modification time is "
            "within this period (e.g. 24h, 7d, 2w) or on/after a local calendar date "
            "(YYYY-MM-DD). An OpenCode database is one file, so a recently changed "
            "database is replayed whole."
        ),
    )
    player.add_argument(
        "--until",
        default=None,
        metavar="WHEN",
        help=(
            "with --latest, only consider transcripts whose file modification time is "
            "on or before this cutoff (e.g. 24h, 7d, 2w) or on/before a local calendar "
            "date (YYYY-MM-DD). An OpenCode database is one file, so a recently changed "
            "database is replayed whole."
        ),
    )
    player.add_argument("--config", default=None,
                        help="policy TOML file whose custom rules are applied "
                             "(default: discovered global/project policy)")
    player.add_argument("--no-config", action="store_true", help="skip global/project policy discovery")
    player.set_defaults(func=_cmd_replay, latest=False)

    from . import stats

    summary = sub.add_parser("stats", help="Show private aggregate session counts")
    _add_source_root_args(summary)
    stats.add_options(summary)

    scan = sub.add_parser(
        "scan",
        help="scan transcript(s) and print a text, Markdown, JSON, SARIF, JUnit, HTML, or CSV audit report",
        description=(
            "Scan one or more agent transcript files/directories. "
            "Exits 0 normally, 1 on errors including skipped files, and 2 when --fail-on is triggered."
        ),
    )
    scan.add_argument("paths", nargs="*", help="JSONL, .jsonl.zst, SQLite files or directories")
    scan.add_argument(
        "--latest",
        nargs="?",
        const=1,
        type=int,
        default=None,
        metavar="N",
        help=(
            "also scan the N newest files by modification time across the selected sources "
            "(each database may include many sessions; older files are not substituted) "
            "(default source: claude-code; default N: 1)"
        ),
    )
    scan.add_argument(
        "--since",
        default=None,
        metavar="WHEN",
        help=(
            "only scan sessions whose file modification time is within this period "
            "(e.g. 24h, 7d, 2w) or on/after a local calendar date (YYYY-MM-DD). "
            "An OpenCode database is one file, so a recently changed database is scanned whole."
        ),
    )
    scan.add_argument(
        "--until",
        default=None,
        metavar="WHEN",
        help=(
            "only scan sessions whose file modification time is on or before this cutoff "
            "(e.g. 24h, 7d, 2w) or on/before a local calendar date (YYYY-MM-DD). "
            "An OpenCode database is one file, so a recently changed database is scanned whole."
        ),
    )
    _add_source_root_args(scan)
    scan.add_argument(
        "--workspace",
        default=None,
        help="override the allowed workspace root (default: transcript cwd)",
    )
    scan.add_argument(
        "--config",
        default=None,
        help="policy TOML file (explicit single source; default: discovered global/project policy)",
    )
    scan.add_argument(
        "--no-config", action="store_true",
        help="skip global/project policy discovery (explicit --config still applies)"
    )
    scan.add_argument(
        "--policy-preset",
        choices=["default", "relaxed", "strict"],
        default=None,
        help="built-in policy preset (default, relaxed, strict). Applies as the lowest-precedence policy layer; config and CLI overrides still win",
    )
    scan.add_argument(
        "--min-severity",
        choices=["info", "low", "medium", "high", "critical"],
        default=None,
        help="only report findings at or above this severity",
    )
    scan.add_argument(
        "--format",
        choices=["text", "md", "json", "sarif", "junit", "html", "csv"],
        default=None,
        help="stdout report format (default: text in a terminal, md for files and pipes)",
    )
    scan.add_argument("--strict-coverage", action="store_true",
                      help="Exit 1 for partial records or any session without recognized tool "
                           "calls. A triggered --fail-on still exits 2.")
    scan.add_argument("--summary", action="store_true",
                      help="Only JSON counts and coverage status; incompatible with --json, "
                           "--md, --sarif, --junit, --html, --csv, --write-baseline and --quiet. Counts do not guarantee anonymity.")
    scan.add_argument("--json", dest="json_out", default=None, help="write JSON report to file")
    scan.add_argument("--md", dest="md_out", default=None, help="write Markdown report to file")
    scan.add_argument("--sarif", dest="sarif_out", default=None, help="write SARIF 2.1.0 report to file")
    scan.add_argument("--junit", dest="junit_out", default=None, help="write JUnit XML report to file")
    scan.add_argument("--html", dest="html_out", default=None, help="write self-contained HTML report to file")
    scan.add_argument("--csv", dest="csv_out", default=None, help="write CSV report to file")
    scan.add_argument(
        "--baseline",
        default=None,
        help="load a JSON baseline file; findings with matching fingerprints are suppressed",
    )
    scan.add_argument(
        "--write-baseline",
        default=None,
        help="write a JSON baseline of this scan's fingerprints (secret-free) to file",
    )
    scan.add_argument("--quiet", action="store_true", help="suppress stdout report")
    scan.add_argument(
        "--fail-on",
        choices=["none", "info", "low", "medium", "high", "critical"],
        default="none",
        help="exit with code 2 if any finding meets this severity",
    )
    scan.add_argument(
        "--rule",
        action="append",
        default=[],
        help="only show findings matching this rule ID (can be specified multiple times or with comma-separated values). Unknown rule IDs produce an error.",
    )
    scan.add_argument(
        "--exclude-rule",
        action="append",
        default=[],
        help="exclude findings matching this rule ID (can be specified multiple times or with comma-separated values). Unknown rule IDs produce an error. "
             "When used with --rule, --rule narrows first, then --exclude-rule removes matching findings.",
    )
    scan.set_defaults(func=_cmd_scan)

    sessions = sub.add_parser(
        "sessions",
        help="list Claude Code, Codex, OpenCode, Gemini CLI, Copilot CLI, and Cline/Roo Code transcripts (metadata only)",
    )
    _add_source_root_args(sessions)
    sessions.add_argument("--search", default="", help="case-insensitive displayed path substring")
    sessions.add_argument("--limit", type=int, default=20, help="max sessions to list (default: 20)")
    sessions.add_argument(
        "--since",
        default=None,
        metavar="WHEN",
        help=(
            "only list sessions whose file modification time is within this period "
            "(e.g. 24h, 7d, 2w) or on/after a local calendar date (YYYY-MM-DD)"
        ),
    )
    sessions.add_argument(
        "--until",
        default=None,
        metavar="WHEN",
        help=(
            "only list sessions whose file modification time is on or before this cutoff "
            "(e.g. 24h, 7d, 2w) or on/before a local calendar date (YYYY-MM-DD)"
        ),
    )
    sessions.add_argument("--json", action="store_true", help="JSON output")
    sessions.set_defaults(func=_cmd_sessions)

    rules = sub.add_parser("rules", help="list detection rules and their limitations")
    rules.add_argument("--json", action="store_true", help="JSON output")
    rules.add_argument(
        "--config",
        default=None,
        help="policy TOML file (explicit single source; default: discovered global/project policy)",
    )
    rules.add_argument(
        "--no-config", action="store_true",
        help="skip global/project policy discovery (explicit --config still applies)"
    )
    rules.add_argument(
        "--policy-preset",
        choices=["default", "relaxed", "strict"],
        default=None,
        help="built-in policy preset (default, relaxed, strict)",
    )
    from .rules import RULES as _BUILTIN_RULES
    category_choices = sorted({r.category for r in _BUILTIN_RULES} | {"custom"})
    rules.add_argument(
        "--category",
        choices=category_choices,
        default=None,
        help="only show rules in this category",
    )
    rules.add_argument(
        "--severity",
        choices=[s.value for s in Severity],
        default=None,
        help="only show rules with this default severity",
    )
    rules.add_argument(
        "--search",
        default="",
        help=(
            "case-insensitive literal search over rule id, title, and description. "
            "Combines with --category and --severity filters."
        ),
    )
    rules.add_argument(
        "--id",
        default=None,
        help="exact rule ID lookup (case-insensitive); prints only that rule as "
             "text, or JSON with --json. --category, --severity and --search do "
             "not narrow an --id lookup",
    )
    rules.set_defaults(func=_cmd_rules)

    mcp = sub.add_parser(
        "mcp",
        help="run a local stdio MCP server exposing audit tools to coding agents",
    )
    mcp.set_defaults(func=_cmd_mcp)

    config_audit = sub.add_parser(
        "config-audit",
        help="review explicit skill or MCP files, stdin or a bundled example",
        description="Review files or stdin offline. Exit 2 for invalid input, 1 for gated findings.",
    )
    from .config_audit import add_arguments

    add_arguments(config_audit)
    config_audit.set_defaults(func=_cmd_config_audit)

    completion = sub.add_parser(
        "completion",
        help="print a shell completion script (bash, zsh, or fish)",
        description=(
            "Print a shell completion script for agent-soc. "
            "The output is deterministic and covers subcommands and options."
        ),
    )
    completion.add_argument(
        "shell",
        choices=("bash", "zsh", "fish"),
        help="shell to generate completions for",
    )
    completion.set_defaults(func=_cmd_completion)

    hook = sub.add_parser(
        "hook",
        help="stop a risky call (PreToolUse/BeforeTool) or audit a session (SessionEnd)",
        description=(
            "Read one hook JSON object from stdin: PreToolUse or SessionEnd from Claude "
            "Code, BeforeTool from Gemini CLI. Before a call, judge it and exit 2 to stop "
            "it when a finding meets the selected severity. For SessionEnd, audit the "
            "transcript it names and exit 2 so that Claude Code shows a short message. "
            "Errors exit 1 and never stop a call."
        ),
    )
    hook.add_argument(
        "--min-severity",
        choices=["info", "low", "medium", "high", "critical"],
        default="high",
        help="only report findings at or above this severity (default: high)",
    )
    hook.add_argument(
        "--baseline",
        default=None,
        help="load a JSON baseline file; findings with matching fingerprints are suppressed",
    )
    hook.add_argument(
        "--policy-preset",
        choices=["default", "relaxed", "strict"],
        default=None,
        help="built-in policy preset (default, relaxed, strict). Applies as the lowest-precedence policy layer; config and CLI overrides still win",
    )
    hook.add_argument(
        "--config",
        default=None,
        help="policy TOML file (explicit single source; default: discovered global/project policy)",
    )
    hook.add_argument(
        "--no-config", action="store_true",
        help="skip global/project policy discovery (explicit --config still applies)",
    )

    def _hook_error(message: str) -> None:
        hook.exit(1, f"{hook.format_usage()}{hook.prog}: error: {_terminal_safe(message)}\n")

    hook.error = _hook_error  # type: ignore[method-assign]
    hook.set_defaults(func=_cmd_hook)

    return parser



def _quick_summary() -> int:
    """Default no-args answer: a short, shareable summary of the last 30 days."""
    try:
        since_ns = parse_since("30d")
    except ValueError:
        since_ns = None

    latest = discover_latest(source="all", since_ns=since_ns)
    if not latest:
        any_logs = discover_latest(source="all")
        print(_display(f"{TOOL_NAME} {__version__}"))
        print()
        if any_logs:
            print("No agent sessions from the last 30 days were found on this computer.")
            print()
            print("To scan older sessions, run:")
            print(f"  {TOOL_NAME} scan --source all")
        else:
            print("No agent sessions were found on this computer.")
            print()
            print("To see what a report looks like, run:")
            print(f"  {TOOL_NAME} demo")
        return EXIT_OK

    try:
        files = expand_inputs([str(p) for p in latest])
    except OSError:
        files = []
    if not files:
        print(_display(f"{TOOL_NAME} {__version__}"))
        print()
        print("Agent sessions were found, but they could not be read.")
        print()
        print(f"To try a sample report instead, run: {TOOL_NAME} demo")
        return EXIT_OK

    if len(files) > 20 and sys.stderr.isatty():
        print(f"Reading {len(files):,} sessions ...", file=sys.stderr)
    sessions, findings, _ = analyze(files, Policy(), diagnostics=ScanDiagnostics(), keep_outputs=False)
    if not sessions:
        print(_display(f"{TOOL_NAME} {__version__}"))
        print()
        print("No agent sessions could be read.")
        print()
        print(f"To see what a report looks like, run: {TOOL_NAME} demo")
        return EXIT_OK

    key_rules = {"SECRET_IN_TOOL_OUTPUT", "SECRET_IN_COMMAND", "SECRET_IN_FILE_WRITE"}
    key_findings = [f for f in findings if f.rule in key_rules]
    services: list[str] = []
    seen_services: set[str] = set()
    for finding in key_findings:
        name = finding.evidence.matched or ""
        if not name or name == "generic_credential_assignment":
            continue
        label = "a private key" if name == "private_key_block" else service_label(name)
        if label not in seen_services:
            seen_services.add(label)
            services.append(label)

    sent_sessions = {
        f.evidence.session_id or f.evidence.path
        for f in findings
        if f.rule in {"EXTERNAL_DATA_TRANSFER", "POSSIBLE_EXFIL_CHAIN"}
    }
    delete_sessions = {
        f.evidence.session_id or f.evidence.path
        for f in findings
        if f.rule in {
            "DESTRUCTIVE_RM", "DATA_DESTRUCTION", "CLOUD_RESOURCE_DELETION",
            "DATABASE_DESTRUCTION", "DISK_DESTRUCTION",
        }
    }

    agent_labels: list[str] = []
    seen_agents: set[str] = set()
    for session in sessions:
        label = _SOURCE_LABEL.get(session.source, session.source)
        if label not in seen_agents:
            seen_agents.add(label)
            agent_labels.append(label)

    print(_display(f"{TOOL_NAME} {__version__} — your last 30 days"))
    print()
    agents = f" ({', '.join(agent_labels)})" if agent_labels else ""
    print(f"Sessions read: {len(sessions)}{agents}")

    if key_findings:
        service_text = f" Services: {', '.join(services)}." if services else ""
        print(f"Keys printed in commands or output: {len(key_findings)}.{service_text}")
    else:
        print("Keys printed in commands or output: none found.")

    if sent_sessions:
        n = len(sent_sessions)
        print(f"Data sent out: signs in {n} session{'s' if n != 1 else ''}.")
    else:
        print("Data sent out: no clear sign found.")

    if delete_sessions:
        n = len(delete_sessions)
        print(f"Data deleted: signs in {n} session{'s' if n != 1 else ''}.")
    else:
        print("Data deleted: no clear sign found.")

    print()
    print("What to do next:")
    print(f"  Full report:     {TOOL_NAME} scan --since 30d --source all")
    print(f"  See one session: {TOOL_NAME} replay --latest --source all")
    print(f"  Try the sample:  {TOOL_NAME} demo")
    return EXIT_OK

def _run(argv: Sequence[str] | None) -> int:
    parser = build_parser()
    argv = list(sys.argv[1:] if argv is None else argv)
    options = argv[:argv.index("--")] if "--" in argv else argv
    if options[:1] == ["stats"]:
        from . import stats

        return stats.run(parser, argv, _load_policy)
    # Match argparse's unambiguous abbreviations before it can echo bad arguments.
    if options[:1] == ["scan"] and any(
        token.startswith("--su") and "--summary".startswith(token.partition("=")[0])
        for token in options
    ):
        return _summary(parser, argv)
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        # A bad hook option must not exit 2; that would block non-SessionEnd events.
        if options[:1] == ["hook"] and exc.code == 2:
            raise SystemExit(1) from exc
        raise
    if not getattr(args, "command", None):
        if sys.stdout.isatty():
            return _quick_summary()
        parser.print_help()
        return EXIT_OK
    return int(args.func(args))


def main(argv: Sequence[str] | None = None) -> int:
    code = EXIT_OK
    try:
        try:
            code = _run(argv)
            return code
        finally:
            # Include argparse exits and small writes buffered until shutdown.
            if argv is None and sys.stdout is not None:
                sys.stdout.flush()
    except BrokenPipeError:
        if argv is None and sys.stdout is sys.__stdout__:
            # Prevent a second flush at interpreter shutdown (exit status 120).
            with open(os.devnull, "w") as sink:
                os.dup2(sink.fileno(), sys.stdout.fileno())
        return code
    except KeyboardInterrupt:  # pragma: no cover
        return 130


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
