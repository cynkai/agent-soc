"""Optional local policy/configuration loading.

Config file example (`.agent-soc.toml`):

```toml
workspace = "/path/to/allowed/workspace"
allow_write = ["~/scratch/**", "/tmp/**"]
allow_domains = ["docs.python.org", "github.com"]
disable_rules = ["OUTBOUND_NETWORK"]
min_severity = "low"

[severity_overrides]
DESTRUCTIVE_RM = "medium"
```
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .models import Severity


@dataclass
class Policy:
    workspace: str | None = None
    allow_write: list[str] = field(default_factory=list)
    allow_domains: list[str] = field(default_factory=list)
    disable_rules: set[str] = field(default_factory=set)
    severity_overrides: dict[str, Severity] = field(default_factory=dict)
    min_severity: Severity = Severity.INFO


def _load_toml(path: Path) -> dict[str, Any]:
    try:
        import tomllib  # Python 3.11+
    except ModuleNotFoundError:  # pragma: no cover - Python 3.10 fallback
        import tomli as tomllib  # type: ignore[no-redef]
    with path.open("rb") as fh:
        try:
            data = tomllib.load(fh)
        except RecursionError as exc:
            raise ValueError("TOML nesting is too deep") from exc
    if not isinstance(data, dict):
        raise ValueError("config root must be a table")
    return data


def _severity(key: str, value: Any) -> Severity:
    if not isinstance(value, str):
        raise ValueError(f"{key} must be a string")
    try:
        return Severity.parse(value)
    except ValueError as exc:
        raise ValueError(f"{key}: {exc}") from exc


def load_policy(path: str | Path | None) -> Policy:
    if path is None:
        return Policy()
    try:
        p = Path(path).expanduser()
    except RuntimeError as exc:
        raise ValueError(f"cannot expand config path: {path}") from exc
    if not p.exists():
        raise FileNotFoundError(f"config file not found: {p}")
    data = _load_toml(p)

    known = {
        "workspace",
        "allow_write",
        "allow_domains",
        "disable_rules",
        "severity_overrides",
        "min_severity",
    }
    unknown = set(data) - known
    if unknown:
        raise ValueError(f"unknown config keys: {', '.join(sorted(unknown))}")

    policy = Policy()
    if "workspace" in data:
        ws = data["workspace"]
        if not isinstance(ws, str):
            raise ValueError("workspace must be a string")
        policy.workspace = ws or None
    for key in ("allow_write", "allow_domains", "disable_rules"):
        value = data.get(key, [])
        if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
            raise ValueError(f"{key} must be a list of strings")
        if key == "allow_write":
            policy.allow_write = value
        elif key == "allow_domains":
            policy.allow_domains = value
        else:
            policy.disable_rules = set(value)
    overrides = data.get("severity_overrides", {})
    if not isinstance(overrides, dict):
        raise ValueError("severity_overrides must be a table")
    for rule, sev in overrides.items():
        policy.severity_overrides[rule] = _severity(f"severity override for {rule}", sev)
    if "min_severity" in data:
        policy.min_severity = _severity("min_severity", data["min_severity"])
    return policy
