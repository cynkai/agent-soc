"""Claude Code SessionEnd hook command."""

from __future__ import annotations

import json
import stat
import sys
from pathlib import Path
from typing import Any

from .baseline import BaselineFingerprints, apply_baseline, load_baseline
from .engine import ScanDiagnostics, analyze
from .models import Severity
from .policy import Policy
from .report import build_coverage

EXIT_OK = 0
EXIT_ERROR = 1
EXIT_FINDINGS = 2

# SessionEnd hook payloads are small; cap stdin to avoid unbounded reads.
MAX_STDIN_BYTES = 1024 * 1024

_ERR_INPUT = "agent-soc: hook: invalid hook input"
_ERR_EVENT = "agent-soc: hook: only SessionEnd is supported"
_ERR_TRANSCRIPT = "agent-soc: hook: missing or unsupported transcript"
_ERR_BASELINE = "agent-soc: hook: baseline missing, invalid, or unsupported"


def _read_stdin() -> str:
    data = sys.stdin.buffer.read(MAX_STDIN_BYTES + 1)
    if len(data) > MAX_STDIN_BYTES:
        raise ValueError("too large")
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError("invalid utf-8") from exc


def _load_payload() -> dict[str, Any]:
    text = _read_stdin()
    if not text.strip():
        raise ValueError("empty")
    try:
        obj = json.loads(text)
    except (json.JSONDecodeError, RecursionError) as exc:
        raise ValueError("bad json") from exc
    if not isinstance(obj, dict):
        raise ValueError("not object")
    return obj


def _transcript_path(payload: dict[str, Any]) -> Path:
    value = payload.get("transcript_path")
    if not isinstance(value, str) or not value.strip():
        raise ValueError("missing transcript_path")
    # Expand ~ like other path inputs, but never echo the value.
    try:
        path = Path(value).expanduser()
    except RuntimeError as exc:
        raise ValueError("bad path") from exc
    return path


def _is_supported_file(path: Path) -> bool:
    if not path.exists() or not path.is_file():
        return False
    name = path.name
    if name.endswith((".jsonl", ".jsonl.zst")):
        return True
    return path.suffix.lower() in (".db", ".sqlite", ".sqlite3")


def _severity_counts(findings: list[Any]) -> dict[str, int]:
    counts: dict[str, int] = {}
    for finding in findings:
        sev = finding.severity.value
        counts[sev] = counts.get(sev, 0) + 1
    # Stable order from highest to lowest.
    order = [s.value for s in Severity]
    return {k: counts[k] for k in reversed(order) if k in counts}


def _load_hook_baseline(value: object) -> BaselineFingerprints | None:
    if not isinstance(value, str) or not value.strip():
        return None
    try:
        path = Path(value).expanduser()
        if not stat.S_ISREG(path.stat().st_mode):
            return None
        return load_baseline(path)
    except Exception:
        # Keep the error fixed and private: no path, contents, or exception text.
        return None


def _format_message(total: int, counts: dict[str, int], incomplete: bool) -> str:
    parts = [f"{name}: {count}" for name, count in counts.items()]
    detail = ", ".join(parts) if parts else "none"
    msg = (
        f"agent-soc hook: {total} finding(s) at or above the selected severity "
        f"({detail})."
    )
    if incomplete:
        msg += " Coverage incomplete; results may be partial."
    msg += " Details: agent-soc scan --latest or agent-soc replay --latest"
    return msg


def run_hook(*, min_severity: str = "high", baseline: str | None = None,
             policy_preset: str | None = None, config: str | None = None,
             no_config: bool = False) -> int:
    try:
        severity = Severity.parse(min_severity)
    except ValueError:
        print(_ERR_INPUT, file=sys.stderr)
        return EXIT_ERROR

    try:
        payload = _load_payload()
    except ValueError:
        print(_ERR_INPUT, file=sys.stderr)
        return EXIT_ERROR

    # Only SessionEnd is supported. Do not scan for other/missing events.
    if payload.get("hook_event_name") != "SessionEnd":
        print(_ERR_EVENT, file=sys.stderr)
        return EXIT_ERROR

    try:
        transcript = _transcript_path(payload)
    except ValueError:
        print(_ERR_INPUT, file=sys.stderr)
        return EXIT_ERROR

    if not _is_supported_file(transcript):
        print(_ERR_TRANSCRIPT, file=sys.stderr)
        return EXIT_ERROR

    # Load policy using the same precedence logic as scan:
    #   preset < discovered global < discovered project
    #   explicit config is a single source above the preset
    #   no_config skips discovery only
    try:
        preset_name = policy_preset
        config_path = config
        if preset_name is None:
            if config_path is not None:
                from .policy import load_policy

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
    except (FileNotFoundError, ValueError, OSError):
        # Policy loading errors are config errors; do not leak paths/details.
        print("agent-soc: hook: policy error", file=sys.stderr)
        return EXIT_ERROR

    policy.min_severity = severity

    diagnostics = ScanDiagnostics()
    # Never print analyze() warnings: they may contain local paths.
    try:
        sessions, findings, _warnings = analyze(
            [transcript], policy, diagnostics=diagnostics, keep_outputs=False
        )
    except Exception:
        # Treat unreadable/unsupported/parse failures as unsupported transcript.
        print(_ERR_TRANSCRIPT, file=sys.stderr)
        return EXIT_ERROR

    if not sessions:
        print(_ERR_TRANSCRIPT, file=sys.stderr)
        return EXIT_ERROR

    baseline_fingerprints: BaselineFingerprints | None = None
    if baseline is not None:
        baseline_fingerprints = _load_hook_baseline(baseline)
        if baseline_fingerprints is None:
            print(_ERR_BASELINE, file=sys.stderr)
            return EXIT_ERROR

    suppressed_count = 0
    if baseline_fingerprints is not None and findings:
        findings, suppressed = apply_baseline(findings, baseline_fingerprints)
        suppressed_count = len(suppressed)

    coverage = build_coverage(
        sessions, skipped_files=diagnostics.skipped_files, partial_records=diagnostics.partial_records
    )
    incomplete = bool(coverage["incomplete"]) or bool(diagnostics.read_limit)

    if not findings:
        return EXIT_OK

    message = _format_message(len(findings), _severity_counts(findings), incomplete)
    if suppressed_count:
        message += f" Suppressed {suppressed_count} finding(s) matched the baseline."
    # SessionEnd cannot be blocked; the reference's exit-code table shows
    # stderr is visible to the user for SessionEnd on exit 2.
    print(message, file=sys.stderr)
    return EXIT_FINDINGS
