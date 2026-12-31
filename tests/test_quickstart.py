"""Offline pin consistency and an explicit, networked maintainer check."""

import re
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
REPO = "https://github.com/cynkai/agent-soc"


def quickstart_pin():
    text = (ROOT / "docs/usage.md").read_text(encoding="utf-8")
    match = re.search(r"\[pinned revision\]\(" + re.escape(REPO) + r"/tree/([a-f0-9]{40})\)", text)
    assert match, "Review link must use a full GitHub commit SHA"
    sha = match.group(1)
    url = f"{REPO}/archive/{sha}.zip"
    assert f"uvx --isolated --no-cache --from {url} agent-soc demo" in text.splitlines()
    assert f"python -m pip install --no-cache-dir {url}" in text.splitlines()
    return sha


def test_quickstart_links():
    quickstart_pin()


if __name__ == "__main__":
    if len(sys.argv) != 2 or not re.fullmatch("[a-f0-9]{40}", sys.argv[1]):
        sys.exit("Supply the full SHA of a reviewed public commit")
    sha = sys.argv[1]
    if sha != quickstart_pin():
        sys.exit("Reviewed commit differs from docs/usage.md")
    with tempfile.TemporaryDirectory(prefix="quickstart café ") as work:
        # Never execute command text or arbitrary URLs from the page.
        subprocess.run(
            ["uvx", "--isolated", "--no-cache", "--from", f"{REPO}/archive/{sha}.zip",
             "agent-soc", "demo", "-o", "demo.html"],
            cwd=work, check=True, timeout=180,
        )
        actual = (Path(work) / "demo.html").read_text(encoding="utf-8")
        if actual != (ROOT / "docs/demo.html").read_text(encoding="utf-8"):
            sys.exit("Pinned replay differs from docs/demo.html")
        print("Pinned replay matches docs/demo.html")
