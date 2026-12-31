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

import errno
import os
import stat
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Any

from .models import Severity

if TYPE_CHECKING:
    from .custom_rules import CustomRule


MAX_POLICY_BYTES = 1024 * 1024


@dataclass
class Policy:
    workspace: str | None = None
    allow_write: list[str] = field(default_factory=list)
    allow_domains: list[str] = field(default_factory=list)
    disable_rules: set[str] = field(default_factory=set)
    severity_overrides: dict[str, Severity] = field(default_factory=dict)
    min_severity: Severity = Severity.INFO
    sources: list[str] = field(default_factory=list)
    custom_rules: tuple[CustomRule, ...] = ()


# Built-in policy presets. Presets are the lowest-precedence policy layer:
# explicit/discovered config overrides preset values, and CLI overrides still
# apply after policy loading. "default" is the identity preset (no changes).
BUILTIN_PRESETS: dict[str, dict[str, Any]] = {
    "default": {},
    "relaxed": {
        "min_severity": "medium",
        "disable_rules": ["OUTBOUND_NETWORK"],
    },
    "strict": {
        "min_severity": "info",
        "severity_overrides": {
            "GIT_HISTORY_REWRITE": "high",
            "INSTRUCTION_FILE_MODIFIED": "high",
            "OUTBOUND_NETWORK": "medium",
            "PERMISSION_WIDENING": "high",
            "SUDO_EXECUTION": "high",
            "TRUSTED_AUTOMATION_MODIFIED": "high",
            "WRITE_OUTSIDE_WORKSPACE": "high",
        },
    },
}

PRESET_NAMES = tuple(BUILTIN_PRESETS)


def preset_names() -> tuple[str, ...]:
    return PRESET_NAMES


def get_builtin_preset(name: str) -> Policy:
    """Return a Policy for a built-in preset name.

    Raises ValueError for unknown names. The returned policy has no sources;
    callers add a synthetic source label when composing with config.
    """
    if name not in BUILTIN_PRESETS:
        known = ", ".join(PRESET_NAMES)
        raise ValueError(f"unknown policy preset {name!r}; known presets: {known}")
    data = BUILTIN_PRESETS[name]
    if not data:
        return Policy()
    return _parse_policy_data(data)


def _read_policy_bytes(path: Path, limit: int) -> bytes:
    before = os.lstat(path)
    if not stat.S_ISREG(before.st_mode):
        raise ValueError("expected regular policy file")
    flags = os.O_RDONLY
    if os.name == "nt":
        if before.st_file_attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT:
            raise ValueError("expected regular policy file")
        flags |= os.O_BINARY
    else:
        flags |= os.O_NOFOLLOW | os.O_NONBLOCK
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise ValueError("expected regular policy file") from None
        raise
    with os.fdopen(fd, "rb") as fh:
        after = os.fstat(fh.fileno())
        if not stat.S_ISREG(after.st_mode) or not os.path.samestat(before, after):
            raise ValueError("expected regular policy file")
        raw = fh.read(limit + 1)
    if len(raw) > limit:
        raise ValueError("policy file too large")
    return raw


def _load_toml(path: Path, *, max_bytes: int | None = None) -> dict[str, Any]:
    try:
        import tomllib  # Python 3.11+
    except ModuleNotFoundError:  # pragma: no cover - Python 3.10 fallback
        import tomli as tomllib  # type: ignore[no-redef]
    limit = MAX_POLICY_BYTES if max_bytes is None else max_bytes
    raw = _read_policy_bytes(path, limit)
    try:
        data = tomllib.loads(raw.decode("utf-8"))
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


def _known_rule_ids() -> set[str]:
    # Lazy import to avoid a circular dependency (rules imports Policy).
    from .rules import RULES

    return {rule.id for rule in RULES}


def _validate_rule_name(kind: str, rule: str, known: set[str]) -> None:
    if rule not in known:
        raise ValueError(
            f"{kind} references unknown rule {rule!r}; known rules: {', '.join(sorted(known))}"
        )


def _clean_string_list(key: str, value: Any) -> list[str]:
    if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
        raise ValueError(f"{key} must be a list of strings")
    cleaned: list[str] = []
    for i, item in enumerate(value):
        if not item.strip():
            raise ValueError(f"{key}[{i}] must not be empty")
        cleaned.append(item)
    return cleaned


def _parse_policy_data(data: dict[str, Any], *, source: str | None = None) -> Policy:
    known = {
        "workspace",
        "allow_write",
        "allow_domains",
        "disable_rules",
        "severity_overrides",
        "min_severity",
        "custom_rules",
    }
    unknown = set(data) - known
    if unknown:
        where = f" in {source}" if source else ""
        raise ValueError(f"unknown config keys{where}: {', '.join(sorted(unknown))}")

    policy = Policy()
    if source:
        policy.sources = [source]
    if "workspace" in data:
        ws = data["workspace"]
        if not isinstance(ws, str):
            raise ValueError("workspace must be a string")
        policy.workspace = ws or None
    for key in ("allow_write", "allow_domains", "disable_rules"):
        if key not in data:
            continue
        value = _clean_string_list(key, data[key])
        if key == "allow_write":
            policy.allow_write = value
        elif key == "allow_domains":
            policy.allow_domains = value
        else:
            seen: set[str] = set()
            duplicates: list[str] = []
            for rule in value:
                if rule in seen and rule not in duplicates:
                    duplicates.append(rule)
                seen.add(rule)
            if duplicates:
                raise ValueError(
                    f"disable_rules contains duplicate entries: {', '.join(sorted(duplicates))}"
                )
            policy.disable_rules = set(value)
    overrides = data.get("severity_overrides", {})
    if not isinstance(overrides, dict):
        raise ValueError("severity_overrides must be a table")
    known_rules = _known_rule_ids()
    if "custom_rules" in data:
        from .custom_rules import parse_custom_rules

        policy.custom_rules = parse_custom_rules(data["custom_rules"], known_rules)
        known_rules |= {rule.id for rule in policy.custom_rules}
    for rule, sev in overrides.items():
        parsed = _severity(f"severity override for {rule}", sev)
        _validate_rule_name("severity_overrides", rule, known_rules)
        policy.severity_overrides[rule] = parsed
    if policy.disable_rules:
        for rule in sorted(policy.disable_rules):
            _validate_rule_name("disable_rules", rule, known_rules)
    conflicts = sorted(policy.disable_rules.intersection(policy.severity_overrides))
    if conflicts:
        raise ValueError(
            "conflicting settings: rules are both disabled and severity-overridden: "
            + ", ".join(conflicts)
        )
    if "min_severity" in data:
        policy.min_severity = _severity("min_severity", data["min_severity"])
    return policy


def _policy_path_exists(path: Path) -> bool:
    # lstat so a symlink (including a broken one) is reported to the loader's
    # regular-file check instead of being followed or treated as missing.
    try:
        os.lstat(path)
    except OSError:
        return False
    return True


def load_policy(path: str | Path | None, *, max_bytes: int | None = None) -> Policy:
    if path is None:
        return Policy()
    try:
        p = Path(path).expanduser()
    except RuntimeError as exc:
        raise ValueError(f"cannot expand config path: {path}") from exc
    if not _policy_path_exists(p):
        raise FileNotFoundError(f"config file not found: {p}")
    data = _load_toml(p, max_bytes=max_bytes)
    return _parse_policy_data(data, source=str(p))


def global_config_path() -> Path:
    xdg = os.environ.get("XDG_CONFIG_HOME")
    base = Path(xdg).expanduser() if xdg else Path.home() / ".config"
    return base / "agent-soc" / "config.toml"


def discover_policy_paths(*, project_dir: str | Path | None = None) -> list[Path]:
    """Return existing discovered policy files in precedence order (low to high)."""
    paths: list[Path] = []
    try:
        global_path = global_config_path()
    except RuntimeError:
        global_path = None
    if global_path is not None and _policy_path_exists(global_path):
        paths.append(global_path)
    root = Path(project_dir) if project_dir is not None else Path(".")
    project_path = root / ".agent-soc.toml"
    if _policy_path_exists(project_path):
        paths.append(project_path)
    return paths


def _merge_policy_data(base: dict[str, Any], override: dict[str, Any]) -> dict[str, Any]:
    # Top-level keys present in the higher-precedence source replace the base.
    # This keeps precedence deterministic and lets project config clear/replace
    # global settings (including severity_overrides and disable_rules).
    merged = dict(base)
    for key, value in override.items():
        merged[key] = value
    # Custom rules add up instead. A project file, which may come from a cloned
    # repository, cannot drop or redefine a rule from the global file.
    if "custom_rules" in base and "custom_rules" in override:
        merged["custom_rules"] = [*base["custom_rules"], *override["custom_rules"]]

    # Resolve cross-source conflicts: when one source disables a rule and the
    # other overrides its severity, the higher-precedence source's key wins.
    base_disabled = set(base.get("disable_rules") or []) if isinstance(base.get("disable_rules"), list) else set()
    base_overrides = set((base.get("severity_overrides") or {}).keys()) if isinstance(base.get("severity_overrides"), dict) else set()
    over_disabled = set(override.get("disable_rules") or []) if isinstance(override.get("disable_rules"), list) else set()
    over_overrides = set((override.get("severity_overrides") or {}).keys()) if isinstance(override.get("severity_overrides"), dict) else set()

    merged_disabled = set(merged.get("disable_rules") or []) if isinstance(merged.get("disable_rules"), list) else set()
    merged_overrides = merged.get("severity_overrides") if isinstance(merged.get("severity_overrides"), dict) else None
    if merged_overrides is not None:
        # Override source explicitly set severity_overrides for a rule that base disabled.
        for rule in sorted(over_overrides.intersection(base_disabled) - over_disabled):
            if rule in merged_disabled and isinstance(merged.get("disable_rules"), list):
                merged["disable_rules"] = [r for r in merged["disable_rules"] if r != rule]
                merged_disabled.discard(rule)
        # Override source explicitly set disable_rules for a rule that base overrode.
        if "disable_rules" in override:
            for rule in sorted(over_disabled.intersection(base_overrides) - over_overrides):
                if rule in merged_overrides:
                    merged_overrides = dict(merged_overrides)
                    merged_overrides.pop(rule, None)
                    merged["severity_overrides"] = merged_overrides

    return merged


def load_discovered_policies(*, project_dir: str | Path | None = None) -> Policy:
    """Load and merge discovered global/project policies.

    Precedence: global config < project .agent-soc.toml. Missing files are
    ignored. Malformed, non-regular, or oversized files raise
    ValueError/FileNotFoundError as config errors.
    """
    merged_data: dict[str, Any] = {}
    sources: list[str] = []
    for path in discover_policy_paths(project_dir=project_dir):
        data = _load_toml(path)
        # Validate each source individually for clear diagnostics.
        _parse_policy_data(data, source=str(path))
        merged_data = _merge_policy_data(merged_data, data)
        sources.append(str(path))
    if not merged_data:
        return Policy()
    policy = _parse_policy_data(merged_data)
    policy.sources = sources
    return policy


def load_policy_with_preset(
    preset: str,
    *,
    config_path: str | Path | None = None,
    no_config: bool = False,
    max_bytes: int | None = None,
    project_dir: str | Path | None = None,
) -> Policy:
    """Load a built-in preset as the base, then apply config over it.

    Precedence (low to high): preset < discovered global < discovered project.
    An explicit config_path is used as a single config source (no discovery),
    still above the preset. no_config skips discovery only (same as --no-config).
    """
    if preset not in BUILTIN_PRESETS:
        known = ", ".join(PRESET_NAMES)
        raise ValueError(f"unknown policy preset {preset!r}; known presets: {known}")

    base = dict(BUILTIN_PRESETS[preset])
    merged = dict(base)

    config_data: dict[str, Any] | None = None
    config_sources: list[str] = []
    if config_path is not None:
        try:
            p = Path(config_path).expanduser()
        except RuntimeError as exc:
            raise ValueError(f"cannot expand config path: {config_path}") from exc
        if not _policy_path_exists(p):
            raise FileNotFoundError(f"config file not found: {p}")
        data = _load_toml(p, max_bytes=max_bytes)
        _parse_policy_data(data, source=str(p))
        config_data = data
        config_sources = [str(p)]
    elif not no_config:
        discovered_merged: dict[str, Any] = {}
        for path in discover_policy_paths(project_dir=project_dir):
            data = _load_toml(path, max_bytes=max_bytes)
            _parse_policy_data(data, source=str(path))
            discovered_merged = _merge_policy_data(discovered_merged, data)
            config_sources.append(str(path))
        if discovered_merged:
            config_data = discovered_merged

    if config_data is not None:
        merged = _merge_policy_data(merged, config_data)
        policy = _parse_policy_data(merged) if merged else Policy()
        policy.sources = [f"preset:{preset}", *config_sources]
        return policy

    # No config layer.
    if preset == "default":
        # Identity preset, no config: preserve existing empty-policy behavior.
        return Policy()
    policy = _parse_policy_data(merged) if merged else Policy()
    policy.sources = [f"preset:{preset}"]
    return policy
