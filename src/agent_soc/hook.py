"""Hook command: Claude Code PreToolUse/SessionEnd and Gemini CLI BeforeTool."""

from __future__ import annotations

import json
import stat
import sys
from pathlib import Path
from typing import Any

from .baseline import BaselineFingerprints, apply_baseline, load_baseline
from .custom_rules import run_policy_rules
from .engine import ScanDiagnostics, analyze
from .models import Session, Severity, ToolCall
from .parsers.gemini_cli import normalize_tool
from .policy import Policy
from .report import build_coverage

EXIT_OK = 0
EXIT_ERROR = 1
EXIT_FINDINGS = 2

# SessionEnd hook payloads are small; cap stdin to avoid unbounded reads.
MAX_STDIN_BYTES = 1024 * 1024

# Before a call: Claude Code sends PreToolUse, Gemini CLI sends BeforeTool.
_CALL_EVENTS = {"PreToolUse": "claude-code", "BeforeTool": "gemini"}

_ERR_INPUT = "agent-soc: hook: invalid hook input"
_ERR_EVENT = "agent-soc: hook: only PreToolUse, BeforeTool and SessionEnd are supported"
_ERR_TRANSCRIPT = "agent-soc: hook: missing or unsupported transcript"
_ERR_BASELINE = "agent-soc: hook: baseline missing, invalid, or unsupported"
_ERR_POLICY = "agent-soc: hook: policy error"
_ERR_EVAL = "agent-soc: hook: evaluation error"

# A before-a-call block reason lists only static rule metadata, never tool input.
_MAX_BLOCK_RULES = 5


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


def _load_hook_policy(
    policy_preset: str | None, config: str | None, no_config: bool
) -> Policy:
    """Load policy using the same precedence logic as scan:
    preset < discovered global < discovered project
    explicit config is a single source above the preset
    no_config skips discovery only
    """
    preset_name = policy_preset
    config_path = config
    if preset_name is None:
        if config_path is not None:
            from .policy import load_policy

            return load_policy(config_path)
        if no_config:
            return Policy()
        from .policy import load_discovered_policies

        return load_discovered_policies()
    from .policy import load_policy_with_preset

    return load_policy_with_preset(preset_name, config_path=config_path, no_config=no_config)


def _call_session(
    payload: dict[str, Any], tool_name: str, tool_input: dict[str, Any], *, source: str
) -> Session:
    """Build the in-memory Session/ToolCall a before-a-call payload describes.

    Field conventions match the parser of the source: source "claude-code" or
    "gemini", one call with no result (the tool has not run), outcome
    "unknown". Gemini tool names and arguments go through the same mapping as
    a Gemini recording, so both judge a call alike. There is no transcript, so
    the synthetic path is a fixed safe value.
    """
    path = "hook://pretooluse" if source == "claude-code" else "hook://beforetool"

    def text(key: str) -> str | None:
        value = payload.get(key)
        return value if isinstance(value, str) else None

    session_id = text("session_id")
    cwd = text("cwd")
    call = ToolCall(
        source=source,
        path=path,
        line=1,
        order=1,
        tool_name=tool_name,
        tool_input=tool_input,
        session_id=session_id,
        cwd=cwd,
        tool_use_id=text("tool_use_id"),
    )
    return Session(
        source=source,
        path=path,
        session_id=session_id,
        cwd=cwd,
        event_count=1,
        tool_calls=[call],
    )


def _format_block_message(findings: list[Any]) -> str:
    """A safe block reason: static rule ids/severities/counts only.

    Never echoes the tool name, tool input, paths, or exception text; Claude
    Code and Gemini CLI both show stderr to the agent and the user when a
    before-a-call hook exits 2.
    """
    entries: list[str] = []
    seen: set[str] = set()
    extra = 0
    for finding in findings:
        rule = finding.rule
        if rule in seen:
            continue
        seen.add(rule)
        if len(entries) >= _MAX_BLOCK_RULES:
            extra += 1
            continue
        entries.append(f"{rule} [{finding.severity.value}]")
    detail = ", ".join(entries)
    if extra:
        detail += f", +{extra} more"
    return (
        f"agent-soc hook: blocked tool call ({len(findings)} finding(s): {detail}). "
        "Follow the agent-soc policy before running this tool call."
    )


def _run_before_call(
    payload: dict[str, Any], *, source: str, severity: Severity, baseline: str | None,
    policy_preset: str | None, config: str | None, no_config: bool,
) -> int:
    """Evaluate one tool call before it runs; exit 2 to block risky calls."""
    tool_name = payload.get("tool_name")
    if not isinstance(tool_name, str) or not tool_name.strip():
        print(_ERR_INPUT, file=sys.stderr)
        return EXIT_ERROR
    tool_input = payload.get("tool_input")
    if not isinstance(tool_input, dict):
        print(_ERR_INPUT, file=sys.stderr)
        return EXIT_ERROR
    if source == "gemini":
        tool_name, tool_input = normalize_tool(tool_name, tool_input)

    try:
        policy = _load_hook_policy(policy_preset, config, no_config)
    except (FileNotFoundError, ValueError, OSError):
        # Policy loading errors are config errors; do not leak paths/details.
        print(_ERR_POLICY, file=sys.stderr)
        return EXIT_ERROR
    policy.min_severity = severity

    session = _call_session(payload, tool_name, tool_input, source=source)
    try:
        findings = run_policy_rules([session], policy)
    except Exception:
        # Fixed safe message: an evaluation failure must never exit 2 (that
        # would block the call for the wrong reason) nor leak paths/secrets.
        print(_ERR_EVAL, file=sys.stderr)
        return EXIT_ERROR

    if baseline is not None:
        baseline_fingerprints = _load_hook_baseline(baseline)
        if baseline_fingerprints is None:
            print(_ERR_BASELINE, file=sys.stderr)
            return EXIT_ERROR
        if findings:
            findings, _suppressed = apply_baseline(findings, baseline_fingerprints)

    if not findings:
        if source == "gemini":
            # Gemini CLI parses stdout as JSON after exit 0; an empty object
            # allows the call. It must stay a single line of JSON.
            print("{}")
        return EXIT_OK

    # Exit 2 blocks the tool call; stderr is shown to the agent/user.
    print(_format_block_message(findings), file=sys.stderr)
    return EXIT_FINDINGS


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

    # SessionEnd audits the transcript; before a call the judge blocks risky
    # calls. Do not scan for other/missing events.
    event = payload.get("hook_event_name")
    source = _CALL_EVENTS.get(event) if isinstance(event, str) else None
    if source is not None:
        return _run_before_call(
            payload, source=source, severity=severity, baseline=baseline,
            policy_preset=policy_preset, config=config, no_config=no_config,
        )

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

    # Load policy using the same precedence logic as scan (shared with the
    # before-a-call path via _load_hook_policy).
    try:
        policy = _load_hook_policy(policy_preset, config, no_config)
    except (FileNotFoundError, ValueError, OSError):
        # Policy loading errors are config errors; do not leak paths/details.
        print(_ERR_POLICY, file=sys.stderr)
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
