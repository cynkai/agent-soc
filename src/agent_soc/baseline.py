"""Deterministic finding fingerprints and baseline suppression.

The baseline format is intentionally small and secret-free: it stores only
fingerprints and non-sensitive scope metadata (rule, transcript path, line,
location, matched label). It never stores excerpts or raw matched values.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

from . import TOOL_NAME, __version__
from .models import Finding
from .redact import compact_path, mask_credentials

BASELINE_SCHEMA_VERSION = 1


class BaselineFingerprints(set[str]):
    """Primary fingerprints plus optional stable call fingerprints."""

    def __init__(self, fingerprints: set[str], stable_fingerprints: set[str] | None = None):
        super().__init__(fingerprints)
        self.stable_fingerprints = stable_fingerprints or set()


def finding_fingerprint(finding: Finding) -> str:
    """Return a deterministic, secret-free fingerprint for a finding.

    The fingerprint scopes a finding to its stable identity: rule, transcript,
    line, location, tool, session/tool-use IDs, and matched label. It
    deliberately excludes excerpts and other free-form text that may contain
    secrets.
    """
    payload = {
        "rule": finding.rule,
        "transcript": finding.evidence.path,
        "line": finding.evidence.line,
        "location": finding.evidence.location,
        "tool": finding.evidence.tool or "",
        "session_id": finding.evidence.session_id or "",
        "tool_use_id": finding.evidence.tool_use_id or "",
        "matched": finding.evidence.matched or "",
    }
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def stable_finding_fingerprint(finding: Finding) -> str | None:
    """Return a stable fingerprint for a finding with a tool-use identity.

    The hash omits transcript path and line so an unchanged tool call can still be
    suppressed when the transcript moves or grows. It is only emitted when both
    session_id and tool_use_id are present; otherwise there is no safe stable identity.
    """
    session_id = finding.evidence.session_id
    tool_use_id = finding.evidence.tool_use_id
    if not session_id or not tool_use_id:
        return None
    payload = {
        "rule": finding.rule,
        "session_id": session_id,
        "tool_use_id": tool_use_id,
        "location": finding.evidence.location,
        "tool": finding.evidence.tool or "",
        "matched": finding.evidence.matched or "",
    }
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _entry(finding: Finding) -> dict[str, Any]:
    matched = finding.evidence.matched or ""
    transcript = compact_path(finding.evidence.path)
    entry: dict[str, Any] = {
        "fingerprint": finding_fingerprint(finding),
        "rule": finding.rule,
        "transcript": mask_credentials(transcript),
        "line": finding.evidence.line,
        "location": finding.evidence.location,
        "matched": mask_credentials(matched),
    }
    stable = stable_finding_fingerprint(finding)
    if stable is not None:
        entry["stable_fingerprint"] = stable
    return entry


def build_baseline(findings: list[Finding], *, generated_at: str | None = None) -> dict[str, Any]:
    """Build a secret-free baseline document from findings."""
    entries = [_entry(f) for f in findings]
    # Deterministic order: fingerprint, then stable scope fields.
    entries.sort(key=lambda e: (e["fingerprint"], e["rule"], e["transcript"], e["line"], e["location"], e["matched"]))
    # Deduplicate identical fingerprints (same finding identity).
    seen: set[str] = set()
    deduped: list[dict[str, Any]] = []
    for entry in entries:
        fp = entry["fingerprint"]
        if fp in seen:
            continue
        seen.add(fp)
        deduped.append(entry)
    doc: dict[str, Any] = {
        "schema_version": BASELINE_SCHEMA_VERSION,
        "tool": {"name": TOOL_NAME, "version": __version__},
        "fingerprints": deduped,
    }
    if generated_at:
        doc["generated_at"] = generated_at
    return doc


def render_baseline(findings: list[Finding], *, generated_at: str | None = None) -> str:
    return json.dumps(build_baseline(findings, generated_at=generated_at), indent=2, ensure_ascii=False) + "\n"


def load_baseline(path: str | Path) -> BaselineFingerprints:
    """Load baseline fingerprints from a JSON file.

    Returns the set of fingerprint strings. Raises ValueError for invalid,
    unreadable, or unsupported baselines. Error messages do not include the
    baseline path.
    """
    p = Path(path).expanduser()
    try:
        raw = p.read_text(encoding="utf-8-sig")
    except FileNotFoundError as exc:
        raise ValueError("baseline file not found") from exc
    except PermissionError as exc:
        raise ValueError("baseline file is not readable") from exc
    except OSError as exc:
        raise ValueError("baseline file could not be read") from exc

    try:
        data = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise ValueError("baseline is not valid JSON") from exc
    except UnicodeError as exc:
        raise ValueError("baseline file could not be read as UTF-8") from exc

    if not isinstance(data, dict):
        raise ValueError("baseline root must be a JSON object")
    schema = data.get("schema_version")
    if schema != BASELINE_SCHEMA_VERSION:
        raise ValueError(
            f"unsupported baseline schema_version: {schema!r} (expected {BASELINE_SCHEMA_VERSION})"
        )
    fingerprints = data.get("fingerprints")
    if not isinstance(fingerprints, list):
        raise ValueError("baseline fingerprints must be a list")
    out: set[str] = set()
    stable: set[str] = set()
    for i, item in enumerate(fingerprints):
        if not isinstance(item, dict):
            raise ValueError(f"baseline fingerprints[{i}] must be an object")
        fp = item.get("fingerprint")
        if not isinstance(fp, str) or not fp:
            raise ValueError(f"baseline fingerprints[{i}].fingerprint must be a non-empty string")
        out.add(fp)
        stable_fp = item.get("stable_fingerprint")
        if isinstance(stable_fp, str) and stable_fp:
            stable.add(stable_fp)
    return BaselineFingerprints(out, stable)


def apply_baseline(
    findings: list[Finding], baseline_fingerprints: set[str] | BaselineFingerprints
) -> tuple[list[Finding], list[Finding]]:
    """Split findings into (active, suppressed) using baseline fingerprints.

    Exact 0.4.0 fingerprints are always honored. When a baseline entry also carries
    a stable_fingerprint (written only when session_id and tool_use_id are present),
    a matching finding is suppressed even if its path or line moved. Findings without
    a stable identity fall back to exact matching only.
    """
    active: list[Finding] = []
    suppressed: list[Finding] = []
    stable_fps = (
        baseline_fingerprints.stable_fingerprints
        if isinstance(baseline_fingerprints, BaselineFingerprints)
        else set()
    )
    for finding in findings:
        fp = finding_fingerprint(finding)
        stable_fp = stable_finding_fingerprint(finding)
        if fp in baseline_fingerprints or (stable_fp is not None and stable_fp in stable_fps):
            suppressed.append(finding)
        else:
            active.append(finding)
    return active, suppressed
