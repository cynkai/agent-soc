#!/usr/bin/env python3
"""Entry point for the composite GitHub Action.

The action installs this package from the action checkout, then runs this
script. It selects session files changed in the push or pull request (or the
explicit ``path`` input), runs ``agent-soc scan --summary`` and publishes
aggregate counts to the job summary and step outputs.

Only counts are published. Transcript content, evidence excerpts and file
paths from the audited repository are never written to the summary or the
outputs.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Mapping, Sequence, TextIO

SEVERITIES = ("info", "low", "medium", "high", "critical")
FAIL_ON_CHOICES = ("none",) + SEVERITIES
POLICY_PRESETS = ("default", "relaxed", "strict")
# Transcript and database formats accepted by ``agent-soc scan``.
SESSION_SUFFIXES = (".jsonl", ".jsonl.zst", ".db", ".sqlite", ".sqlite3")

NO_CHANGES = "no changed session files; nothing to audit"

EXIT_OK = 0
EXIT_ERROR = 1
EXIT_FINDINGS = 2

Run = Callable[..., subprocess.CompletedProcess]


class InputError(ValueError):
    """Invalid action input or an unusable Git revision."""


BASELINE_ERROR = "baseline is missing, invalid, or unsupported"


@dataclass(frozen=True)
class Inputs:
    paths: tuple[str, ...] = ()
    changed: bool = True
    base: str = ""
    fail_on: str = "high"
    min_severity: str = ""
    workspace: str = ""
    config: str = ""
    policy_preset: str = ""
    baseline: str = ""
    strict_coverage: bool = False
    csv: str = ""


def _text(env: Mapping[str, str], name: str) -> str:
    return (env.get(name) or "").strip()


def _flag(env: Mapping[str, str], name: str, default: bool) -> bool:
    value = _text(env, name).lower()
    if not value:
        return default
    if value in ("true", "1"):
        return True
    if value in ("false", "0"):
        return False
    raise InputError(f"{name} must be true or false")


def _git_revision(value: str, label: str) -> str:
    if not value or value.startswith("-") or any(ch.isspace() or ord(ch) < 32 for ch in value):
        raise InputError(f"{label} revision is invalid")
    return value


def parse_inputs(env: Mapping[str, str]) -> Inputs:
    """Read and validate the INPUT_* variables passed by action.yml."""
    raw_paths = env.get("INPUT_PATH") or ""
    # splitlines() also splits literal filename characters such as U+2028.
    paths = tuple(line.strip() for line in raw_paths.split("\n") if line.strip())

    fail_on = (_text(env, "INPUT_FAIL_ON") or "high").lower()
    if fail_on not in FAIL_ON_CHOICES:
        raise InputError(f"fail-on must be one of {', '.join(FAIL_ON_CHOICES)}")

    min_severity = _text(env, "INPUT_MIN_SEVERITY").lower()
    if min_severity and min_severity not in SEVERITIES:
        raise InputError(f"min-severity must be one of {', '.join(SEVERITIES)}")

    policy_preset = _text(env, "INPUT_POLICY_PRESET").lower()
    if policy_preset and policy_preset not in POLICY_PRESETS:
        raise InputError(
            f"policy-preset must be one of {', '.join(POLICY_PRESETS)}"
        )

    return Inputs(
        paths=paths,
        changed=_flag(env, "INPUT_CHANGED", True),
        base=_text(env, "INPUT_BASE"),
        fail_on=fail_on,
        min_severity=min_severity,
        workspace=_text(env, "INPUT_WORKSPACE"),
        config=_text(env, "INPUT_CONFIG"),
        policy_preset=policy_preset,
        baseline=_text(env, "INPUT_BASELINE"),
        strict_coverage=_flag(env, "INPUT_STRICT_COVERAGE", False),
        csv=_text(env, "INPUT_CSV"),
    )


def session_files(names: Sequence[str]) -> list[str]:
    """Keep changed files that ``agent-soc scan`` can read as sessions."""
    return [name for name in names if name.lower().endswith(SESSION_SUFFIXES)]


def event_base(env: Mapping[str, str]) -> str:
    """Base revision from the GitHub event payload, or an empty string."""
    event_path = env.get("GITHUB_EVENT_PATH") or ""
    if not event_path:
        return ""
    try:
        event = json.loads(Path(event_path).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return ""
    if not isinstance(event, dict):
        return ""
    pull_request = event.get("pull_request")
    if isinstance(pull_request, dict):
        base = pull_request.get("base")
        if isinstance(base, dict):
            sha = str(base.get("sha") or "").strip()
            if sha:
                return sha
    before = str(event.get("before") or "").strip()
    if before and set(before) != {"0"}:
        return before
    return ""


def head_revision(env: Mapping[str, str]) -> str:
    return (env.get("GITHUB_SHA") or "").strip() or "HEAD"


def changed_files(
    base: str, head: str, *, cwd: str | None = None, run: Run = subprocess.run
) -> list[str]:
    """Names of files added or changed between two Git revisions."""
    base = _git_revision(base, "base")
    head = _git_revision(head, "head")
    result = run(
        ["git", "diff", "--name-only", "-z", "--diff-filter=ACMR", base, head, "--"],
        cwd=cwd,
        capture_output=True,
        check=False,
    )
    if result.returncode != 0:
        raise InputError(
            "could not compare the base and head revisions. Fetch enough history "
            "(actions/checkout with fetch-depth: 0) or pass path instead."
        )
    return [os.fsdecode(name) for name in result.stdout.split(b"\0") if name]


def resolve_base(
    inputs: Inputs,
    env: Mapping[str, str],
    *,
    cwd: str | None = None,
    run: Run = subprocess.run,
) -> str:
    """Pick the revision to diff against for changed-session discovery."""
    if inputs.base:
        return inputs.base
    base = event_base(env)
    if base:
        return base
    probe = run(
        ["git", "rev-parse", "--verify", "--quiet", "HEAD^"],
        cwd=cwd,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    if probe.returncode == 0:
        return "HEAD^"
    raise InputError(
        "no base revision for changed sessions. Pass base, or set changed to "
        "false and pass path."
    )


def scan_command(
    targets: Sequence[str], inputs: Inputs, *, summary: bool = True, include_csv: bool = True
) -> list[str]:
    command = ["agent-soc", "scan"]
    if summary:
        command.append("--summary")
    command += ["--fail-on", inputs.fail_on]
    if inputs.workspace:
        command.append(f"--workspace={inputs.workspace}")
    if inputs.config:
        command.append(f"--config={inputs.config}")
    else:
        # Ignore an ambient .agent-soc.toml so a changed policy file cannot
        # silently weaken the gate. Pass config to apply a reviewed policy.
        command.append("--no-config")
    if inputs.policy_preset:
        command.append(f"--policy-preset={inputs.policy_preset}")
    if inputs.baseline:
        command.append(f"--baseline={inputs.baseline}")
    if inputs.min_severity:
        command += ["--min-severity", inputs.min_severity]
    if inputs.strict_coverage:
        command.append("--strict-coverage")
    if include_csv and inputs.csv:
        command.append(f"--csv={inputs.csv}")
    return [*command, "--", *targets]


def validate_baseline(path: str, *, cwd: str | None = None) -> None:
    """Raise InputError when a baseline path cannot be used.

    The message is fixed so it never leaks the path or file contents.
    """
    base = Path(cwd) if cwd else None
    target = Path(path)
    if base is not None and not target.is_absolute():
        target = base / target
    try:
        raw = target.read_text(encoding="utf-8-sig")
        data = json.loads(raw)
    except (OSError, ValueError, RecursionError) as exc:
        raise InputError(BASELINE_ERROR) from exc
    if not isinstance(data, dict):
        raise InputError(BASELINE_ERROR)
    if data.get("schema_version") != 1:
        raise InputError(BASELINE_ERROR)
    fingerprints = data.get("fingerprints")
    if not isinstance(fingerprints, list):
        raise InputError(BASELINE_ERROR)
    for item in fingerprints:
        if not isinstance(item, dict):
            raise InputError(BASELINE_ERROR)
        fp = item.get("fingerprint")
        if not isinstance(fp, str) or not fp:
            raise InputError(BASELINE_ERROR)


def empty_counts() -> dict:
    return {
        "sessions": 0,
        "sessions_without_tool_calls": 0,
        "tool_calls": 0,
        "skipped_files": 0,
        "partial_records": False,
        "read_limit": False,
        "incomplete": True,
        "findings": 0,
        "by_severity": {level: 0 for level in SEVERITIES},
    }


def _count(value: object) -> int:
    if isinstance(value, bool):
        return int(value)
    if isinstance(value, int) and value >= 0:
        return value
    return 0


def parse_counts(stdout: str) -> dict:
    """Keep only the known aggregate keys from ``scan --summary`` output."""
    try:
        data, _ = json.JSONDecoder().raw_decode(stdout or "")
    except (TypeError, ValueError):
        return empty_counts()
    if not isinstance(data, dict):
        return empty_counts()
    raw_severity = data.get("by_severity")
    by_severity = raw_severity if isinstance(raw_severity, dict) else {}
    counts = empty_counts()
    counts.update(
        sessions=_count(data.get("sessions")),
        sessions_without_tool_calls=_count(data.get("sessions_without_tool_calls")),
        tool_calls=_count(data.get("tool_calls")),
        skipped_files=_count(data.get("skipped_files")),
        read_limit=data.get("read_limit") is True,
        partial_records=data.get("partial_records") is True,
        incomplete=data.get("incomplete") is not False,
        findings=_count(data.get("findings")),
        by_severity={level: _count(by_severity.get(level)) for level in SEVERITIES},
    )
    if "baseline_suppressed" in data:
        suppressed = data.get("baseline_suppressed")
        if isinstance(suppressed, int) and not isinstance(suppressed, bool) and suppressed >= 0:
            counts["baseline_suppressed"] = suppressed
    return counts


def coverage_label(counts: Mapping[str, object]) -> str:
    return "incomplete" if counts.get("incomplete") else "complete"


def _coverage_details(counts: Mapping[str, object]) -> str:
    details: list[str] = []
    if counts.get("skipped_files"):
        details.append(f"{counts['skipped_files']} skipped file(s)")
    if counts.get("partial_records"):
        details.append("partial records")
    if counts.get("sessions_without_tool_calls"):
        details.append(f"{counts['sessions_without_tool_calls']} session(s) without tool calls")
    label = coverage_label(counts)
    return f"{label} ({', '.join(details)})" if details else label


def render_summary(
    counts: Mapping[str, object], fail_on: str, exit_code: int, *, no_changes: bool = False,
    baseline_applied: bool = False, baseline_suppressed: int | None = None,
) -> str:
    """Markdown job summary built from aggregate counts only."""
    if exit_code == EXIT_OK:
        if no_changes:
            result = f"Passed: {NO_CHANGES}"
        elif counts.get("incomplete"):
            result = "Passed with incomplete coverage"
        else:
            result = "Passed"
    elif exit_code == EXIT_FINDINGS:
        result = f"Failed: a finding reached `{fail_on}`"
    else:
        result = "Failed: audit error (see the job log)"
    by_severity = counts.get("by_severity") or {}
    rows = [
        ("Sessions", counts.get("sessions", 0)),
        ("Tool calls", counts.get("tool_calls", 0)),
        ("Findings", counts.get("findings", 0)),
        ("Critical", by_severity.get("critical", 0)),
        ("High", by_severity.get("high", 0)),
        ("Medium", by_severity.get("medium", 0)),
        ("Low", by_severity.get("low", 0)),
        ("Info", by_severity.get("info", 0)),
        ("Fail on", f"`{fail_on}`"),
        ("Coverage", _coverage_details(counts)),
    ]
    if baseline_applied:
        if baseline_suppressed is None:
            rows.append(("Baseline", "applied"))
        else:
            rows.append(("Baseline", f"applied, {baseline_suppressed} suppressed"))
    lines = [
        "### agent-soc session audit",
        "",
        "| Metric | Value |",
        "| --- | --- |",
        *(f"| {name} | {value} |" for name, value in rows),
        "",
        f"**{result}** (exit {exit_code}).",
        "",
    ]
    if baseline_applied:
        lines.extend([
            "> Baseline was applied. Findings in the baseline are not counted.",
            "",
        ])
    if counts.get("read_limit"):
        lines.extend([
            "> **Incomplete audit: read limit exceeded.** Remaining records were not scanned.",
            "",
        ])
    elif counts.get("partial_records"):
        lines.extend([
            "> **Incomplete audit: some records could not be parsed.** "
            "Check for truncated or malformed data.",
            "",
        ])
    lines += [
        "Aggregate counts only. This action does not publish transcript "
        "content, evidence excerpts or audited file paths.",
        "",
    ]
    return "\n".join(lines)


def output_values(
    counts: Mapping[str, object], exit_code: int, csv_path: str = ""
) -> dict[str, str]:
    by_severity = counts.get("by_severity") or {}
    return {
        "findings": str(counts.get("findings", 0)),
        "by-severity": json.dumps(by_severity, sort_keys=True, separators=(",", ":")),
        "sessions": str(counts.get("sessions", 0)),
        "tool-calls": str(counts.get("tool_calls", 0)),
        "coverage": coverage_label(counts),
        "exit-code": str(exit_code),
        "csv-path": csv_path,
    }


def write_outputs(
    stream: TextIO, counts: Mapping[str, object], exit_code: int, csv_path: str = ""
) -> None:
    for key, value in output_values(counts, exit_code, csv_path).items():
        stream.write(f"{key}={value}\n")


def publish(
    env: Mapping[str, str], counts: Mapping[str, object], fail_on: str, exit_code: int,
    *, no_changes: bool = False, baseline_applied: bool = False,
    baseline_suppressed: int | None = None, csv_path: str = "",
) -> None:
    output_path = env.get("GITHUB_OUTPUT")
    if output_path:
        with open(output_path, "a", encoding="utf-8") as stream:
            write_outputs(stream, counts, exit_code, csv_path)
    summary_path = env.get("GITHUB_STEP_SUMMARY")
    if summary_path:
        with open(summary_path, "a", encoding="utf-8") as stream:
            stream.write(
                render_summary(
                    counts, fail_on, exit_code,
                    no_changes=no_changes, baseline_applied=baseline_applied,
                    baseline_suppressed=baseline_suppressed,
                )
            )


def main(
    env: Mapping[str, str] | None = None,
    run: Run = subprocess.run,
    out: TextIO = sys.stdout,
    err: TextIO = sys.stderr,
) -> int:
    env = dict(os.environ if env is None else env)
    try:
        inputs = parse_inputs(env)
    except InputError as exc:
        print(f"agent-soc action: {exc}", file=err)
        # Never interpolate unvalidated inputs into the Markdown summary.
        publish(env, empty_counts(), "unavailable", EXIT_ERROR)
        return EXIT_ERROR

    baseline_applied = bool(inputs.baseline)

    def launch_error(program: str) -> int:
        print(
            f"agent-soc action: could not start {program}. Check the workspace and PATH.",
            file=err,
        )
        publish(env, empty_counts(), inputs.fail_on, EXIT_ERROR, csv_path=inputs.csv)
        return EXIT_ERROR

    def fail(message: str) -> int:
        print(f"agent-soc action: {message}", file=err)
        publish(env, empty_counts(), inputs.fail_on, EXIT_ERROR, csv_path=inputs.csv)
        return EXIT_ERROR

    cwd = env.get("GITHUB_WORKSPACE") or None
    if inputs.baseline:
        try:
            validate_baseline(inputs.baseline, cwd=cwd)
        except InputError as exc:
            return fail(str(exc))
    targets = list(inputs.paths)
    if not targets:
        if not inputs.changed:
            return fail("path is empty and changed is false")
        try:
            base = resolve_base(inputs, env, cwd=cwd, run=run)
            names = changed_files(base, head_revision(env), cwd=cwd, run=run)
        except OSError:
            return launch_error("Git")
        except InputError as exc:
            return fail(str(exc))
        targets = session_files(names)
        if not targets:
            counts = empty_counts()
            publish(env, counts, inputs.fail_on, EXIT_OK, no_changes=True, csv_path=inputs.csv)
            print(f"agent-soc action: {NO_CHANGES}", file=out)
            return EXIT_OK

    try:
        result = run(
            scan_command(targets, inputs, summary=True, include_csv=False),
            cwd=cwd,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
        )
    except OSError:
        return launch_error("agent-soc")
    exit_code = (
        result.returncode
        if result.returncode in (EXIT_OK, EXIT_ERROR, EXIT_FINDINGS)
        else EXIT_ERROR
    )
    counts = parse_counts(result.stdout)
    baseline_suppressed = counts.get("baseline_suppressed")
    if not isinstance(baseline_suppressed, int) or isinstance(baseline_suppressed, bool):
        baseline_suppressed = None

    if inputs.csv and exit_code in (EXIT_OK, EXIT_FINDINGS):
        csv_cmd = scan_command(targets, inputs, summary=False, include_csv=True)
        csv_cmd.insert(2, "--quiet")
        try:
            csv_result = run(
                csv_cmd,
                cwd=cwd,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                check=False,
            )
        except OSError:
            return launch_error("agent-soc")
        csv_exit = (
            csv_result.returncode
            if csv_result.returncode in (EXIT_OK, EXIT_ERROR, EXIT_FINDINGS)
            else EXIT_ERROR
        )
        if csv_exit == EXIT_ERROR:
            publish(
                env, counts, inputs.fail_on, EXIT_ERROR,
                baseline_applied=baseline_applied and exit_code in (EXIT_OK, EXIT_FINDINGS),
                baseline_suppressed=baseline_suppressed,
                csv_path=inputs.csv,
            )
            print(
                "agent-soc action: could not write CSV report. "
                "Choose a writable csv path separate from inputs and configuration.",
                file=err,
            )
            return EXIT_ERROR

    publish(
        env, counts, inputs.fail_on, exit_code,
        baseline_applied=baseline_applied and exit_code in (EXIT_OK, EXIT_FINDINGS),
        baseline_suppressed=baseline_suppressed,
        csv_path=inputs.csv,
    )
    # The scan's stderr is intentionally not echoed: parser diagnostics can
    # contain private paths and database error text.
    print(
        f"agent-soc action: sessions={counts['sessions']} "
        f"findings={counts['findings']} coverage={coverage_label(counts)} "
        f"exit={exit_code}",
        file=out,
    )
    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
