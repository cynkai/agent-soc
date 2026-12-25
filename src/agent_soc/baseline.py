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

from . import SCHEMA_VERSION, TOOL_NAME, __version__
from .models import Finding
from .redact import compact_path, mask_credentials

BASELINE_SCHEMA_VERSION = 1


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


def _entry(finding: Finding) -> dict[str, Any]:
    matched = finding.evidence.matched or ""
    transcript = compact_path(finding.evidence.path)
    return {
        "fingerprint": finding_fingerprint(finding),
        "rule": finding.rule,
        "transcript": mask_credentials(transcript),
        "line": finding.evidence.line,
        "location": finding.evidence.location,
        "matched": mask_credentials(matched),
    }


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


def load_baseline(path: str | Path) -> set[str]:
    """Load baseline fingerprints from a JSON file.

    Returns the set of fingerprint strings. Raises ValueError for invalid
    formats and OSError/FileNotFoundError for unreadable files.
    """
    p = Path(path).expanduser()
    data = json.loads(p.read_text(encoding="utf-8"))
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
    for i, item in enumerate(fingerprints):
        if not isinstance(item, dict):
            raise ValueError(f"baseline fingerprints[{i}] must be an object")
        fp = item.get("fingerprint")
        if not isinstance(fp, str) or not fp:
            raise ValueError(f"baseline fingerprints[{i}].fingerprint must be a non-empty string")
        out.add(fp)
    return out


def apply_baseline(findings: list[Finding], baseline_fingerprints: set[str]) -> tuple[list[Finding], list[Finding]]:
    """Split findings into (active, suppressed) using baseline fingerprints."""
    active: list[Finding] = []
    suppressed: list[Finding] = []
    for finding in findings:
        if finding_fingerprint(finding) in baseline_fingerprints:
            suppressed.append(finding)
        else:
            active.append(finding)
    return active, suppressed
