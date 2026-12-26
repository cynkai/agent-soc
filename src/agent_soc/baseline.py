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
    """Fingerprint set plus entry metadata for conservative fallback matching."""

    def __init__(self, fingerprints: set[str], entries: list[dict[str, Any]]):
        super().__init__(fingerprints)
        self.entries = entries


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


def _transcript_key(path: str) -> str:
    """Normalize a transcript path for conservative metadata fallback matching.

    This does not affect fingerprint computation (fingerprints remain 0.4.0-compatible).
    Normalization is limited to display/transport differences: home/absolute-path
    compaction (as stored in baseline entries), path separators, and compression
    suffixes for the same JSONL transcript.
    """
    p = mask_credentials(compact_path(path)).replace("\\", "/")
    name = p.rsplit("/", 1)[-1]
    for suffix in (".jsonl.zst", ".jsonl.gz", ".jsonl"):
        if name.endswith(suffix):
            name = name[: -len(suffix)]
            break
    return name


def _entry_key(entry: dict[str, Any]) -> tuple[str, str, str, str] | None:
    rule = entry.get("rule")
    transcript = entry.get("transcript")
    location = entry.get("location")
    matched = entry.get("matched")
    if not all(isinstance(v, str) for v in (rule, transcript, location, matched)):
        return None
    t = str(transcript).replace("\\", "/")
    name = t.rsplit("/", 1)[-1]
    for suffix in (".jsonl.zst", ".jsonl.gz", ".jsonl"):
        if name.endswith(suffix):
            name = name[: -len(suffix)]
            break
    return (str(rule), name, str(location), str(matched))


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
    entries: list[dict[str, Any]] = []
    for i, item in enumerate(fingerprints):
        if not isinstance(item, dict):
            raise ValueError(f"baseline fingerprints[{i}] must be an object")
        fp = item.get("fingerprint")
        if not isinstance(fp, str) or not fp:
            raise ValueError(f"baseline fingerprints[{i}].fingerprint must be a non-empty string")
        out.add(fp)
        entries.append(item)
    return BaselineFingerprints(out, entries)


def _finding_meta_key(finding: Finding) -> tuple[str, str, str, str]:
    return (
        finding.rule,
        _transcript_key(finding.evidence.path),
        finding.evidence.location,
        mask_credentials(finding.evidence.matched or ""),
    )


def apply_baseline(findings: list[Finding], baseline_fingerprints: set[str] | BaselineFingerprints) -> tuple[list[Finding], list[Finding]]:
    """Split findings into (active, suppressed) using baseline fingerprints.

    Exact fingerprint matches are applied first (0.4.0-compatible). When the
    baseline includes entry metadata, a conservative fallback also matches
    unchanged findings whose line shifted (e.g. the transcript grew before the
    finding) or whose transcript path was represented differently. Fallback is
    count-limited so new findings are never hidden.
    """
    active: list[Finding] = []
    suppressed: list[Finding] = []

    meta: dict[tuple[str, str, str, str], list[int]] = {}
    entries = baseline_fingerprints.entries if isinstance(baseline_fingerprints, BaselineFingerprints) else []
    for entry in entries:
        key = _entry_key(entry)
        if key is None:
            continue
        line = entry.get("line")
        if not isinstance(line, int):
            continue
        meta.setdefault(key, []).append(line)
    for lines in meta.values():
        lines.sort()

    for finding in findings:
        fp = finding_fingerprint(finding)
        if fp in baseline_fingerprints:
            suppressed.append(finding)
            key = _finding_meta_key(finding)
            lines = meta.get(key)
            if lines:
                target = finding.evidence.line
                idx = min(range(len(lines)), key=lambda i: abs(lines[i] - target))
                lines.pop(idx)
                if not lines:
                    del meta[key]
            continue

        key = _finding_meta_key(finding)
        lines = meta.get(key)
        if lines:
            target = finding.evidence.line
            idx = min(range(len(lines)), key=lambda i: abs(lines[i] - target))
            lines.pop(idx)
            if not lines:
                del meta[key]
            suppressed.append(finding)
            continue

        active.append(finding)
    return active, suppressed
