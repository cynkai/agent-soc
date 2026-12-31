"""Release metadata stays consistent and installable."""

import importlib
import re
from pathlib import Path

try:
    import tomllib
except ModuleNotFoundError:  # Python 3.10
    import tomli as tomllib

from agent_soc import __version__

ROOT = Path(__file__).resolve().parents[1]


def project() -> dict:
    data = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    return data["project"]


def test_version_has_one_source() -> None:
    data = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    assert "version" not in data["project"]
    assert "version" in data["project"]["dynamic"]
    assert data["tool"]["hatch"]["version"]["path"] == "src/agent_soc/__init__.py"
    assert re.fullmatch(r"\d+\.\d+\.\d+([abc]|rc|\.post|\.dev)?\d*", __version__)


def test_release_metadata() -> None:
    data = project()
    assert data["name"] == "agent-soc"
    assert data["readme"] == "README.md"
    assert (ROOT / data["readme"]).is_file()
    assert data["license"] == "MIT"
    assert data["license-files"] == ["LICENSE"]
    assert (ROOT / "LICENSE").is_file()
    assert data["requires-python"] == ">=3.10"
    assert not any(c.startswith("License ::") for c in data["classifiers"])
    assert "Development Status :: 3 - Alpha" in data["classifiers"]


def test_entry_point_resolves() -> None:
    target = project()["scripts"]["agent-soc"]
    module_name, attribute = target.split(":")
    entry = getattr(importlib.import_module(module_name), attribute)
    assert callable(entry)


def test_extras_cover_development_and_release() -> None:
    extras = project()["optional-dependencies"]
    assert any(d.startswith("pytest") for d in extras["dev"])
    assert any(d.startswith("pyyaml") for d in extras["dev"])
    assert any(d.startswith("build") for d in extras["release"])
    assert any(d.startswith("twine") for d in extras["release"])


def test_readme_links_work_outside_the_repository() -> None:
    """PyPI renders README.md as the long description; relative links break there."""
    text = (ROOT / "README.md").read_text(encoding="utf-8")
    relative = [
        target
        for target in re.findall(r"\]\(([^)\s]+)\)", text)
        if not target.startswith(("https://", "http://", "#", "mailto:"))
    ]
    assert relative == []

def test_python_version_metadata_matches_supported_range() -> None:
    data = project()
    assert data["requires-python"] == ">=3.10"
    versions = [
        c.split("::")[-1].strip()
        for c in data["classifiers"]
        if c.startswith("Programming Language :: Python :: 3.")
    ]
    assert versions == ["3.10", "3.11", "3.12", "3.13"]

