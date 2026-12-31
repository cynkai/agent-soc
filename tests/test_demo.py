import re
import socket
import subprocess
from html.parser import HTMLParser
from pathlib import Path

from agent_soc import cli, replay

ROOT = Path(__file__).resolve().parents[1]


class Elements(HTMLParser):
    def __init__(self):
        super().__init__()
        self.buttons = []
        self.ids = []
        self.tabindex = []
        self.open = None

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if "id" in attrs:
            self.ids.append(attrs["id"])
        if "tabindex" in attrs:
            self.tabindex.append(attrs["tabindex"])
        if tag == "button":
            self.open = {"attrs": attrs, "text": ""}
            self.buttons.append(self.open)

    def handle_data(self, data):
        if self.open is not None:
            self.open["text"] += data

    def handle_endtag(self, tag):
        if tag == "button":
            self.open = None


def test_demo_evidence(tmp_path, capsys):
    out = tmp_path / "replay.html"
    assert cli.main(["demo", "-o", str(out)]) == 0
    report = capsys.readouterr().out
    page = out.read_text(encoding="utf-8")
    assert page == (ROOT / "docs/demo.html").read_text(encoding="utf-8")
    guide = (ROOT / "docs/investigate.md").read_text(encoding="utf-8")
    calls = replay.demo().tool_calls
    assert [c.tool_name for c in calls[2:]] == ["Edit", "Read", "Bash", "Bash"]
    assert len(calls) == 6
    rows = re.findall(r"\| (\d+) \| (\w+) \| `(\w+)` \| (\d+|—) \|", guide)
    assert len(rows) == 4
    steps = re.findall(r'data-step="(\d+)">L(\d+)', page)
    assert [int(line) for _, line in steps] == [3, 4, 5]
    for index, line in steps:
        assert calls[int(index)].line == int(line)
    sections = report.split("### [")[1:]
    assert len(sections) == len(rows)
    # The report starts with the highest severity, the page and the guide with the first line.
    for (line, level, rule, related), section in zip(sorted(rows, key=lambda row: row[1]), sections):
        assert section.startswith(level.upper() + "]") and rule in section.splitlines()[0]
        locations = [line] if related == "—" else [line, related]
        assert re.findall(r"`demo\.jsonl:(\d+)`", section) == locations
        if related != "—":
            assert f"Related: S1 L{related}" in page
        shortcuts = re.findall(r'data-event="(\d+)" data-level="(\w+)"[^>]*>S1 L(\d+) · (\w+)', page)
        assert [(line, level.title(), rule) for _, level, line, rule in shortcuts] == [
            row[:3] for row in rows
        ]
        assert len(re.findall(r'data-rule="(\w+)"', page)) == len(shortcuts)
    for index, _, line, _ in shortcuts:
        assert calls[int(index)].line == int(line)


def test_demo_accessibility():
    page = (ROOT / "docs/demo.html").read_text(encoding="utf-8")
    assert '<html lang="en">' in page
    viewport = re.search(r'<meta name="viewport" content="([^"]*)">', page).group(1)
    assert "maximum-scale" not in viewport and "user-scalable=no" not in viewport.replace(" ", "")
    assert page.count("<h1>") == page.count("<main>") == 1
    assert page.index("<header>") < page.index("<main>") < page.index("<h1>")
    for marker in ('<details>', '<section aria-label="Finding controls">', '<aside aria-label="Findings">',
                   '<nav aria-label="Playback">', '<div id="events" role="region" aria-label="Event timeline"'):
        assert page.index("<main>") < page.index(marker) < page.index("</main>")
    assert page.index("</main>") < page.index("<footer>")
    assert "<footer><p>S = session" in page
    assert 'role="status"' in page
    assert 'aria-live="polite"' in page
    assert 'aria-atomic="true"' in page
    assert 'aria-label="Event"' in page
    assert "@media(prefers-reduced-motion:reduce)" in page
    assert len(re.findall(r"<label>[^<]*<select", page)) == 3
    assert '<label>Rule <select id="rule">' in page
    elements = Elements()
    elements.feed(page)
    assert elements.buttons
    for button in elements.buttons:
        assert button["text"].strip() or button["attrs"].get("aria-label")
    assert len(set(elements.ids)) == len(elements.ids)
    assert all(int(value) <= 0 for value in elements.tabindex)
    assert 'id="prev" aria-label="Previous finding">Previous finding</button>' in page
    assert 'id="next" aria-label="Next finding">Next finding</button>' in page
    assert "Previous finding of ${current + 1} of ${visible.length}" in page
    assert "Next finding of ${current + 2} of ${visible.length}" in page
    assert ": 'No findings');" in page


def test_walkthrough_links():
    guide = (ROOT / "docs/investigate.md").read_text(encoding="utf-8")
    usage = (ROOT / "docs/usage.md").read_text(encoding="utf-8")
    assert "](investigate.md)" in usage
    assert "agent-soc demo -o replay.html" in usage
    assert guide.count("<details>") == guide.count("</details>") == 4
    for source, target, prefix in [(guide, guide, ""), (guide, usage, "usage.md")]:
        headings = re.findall(r"^## (.+)$", target, re.M)
        anchors = {title.lower().replace(" ", "-") for title in headings}
        links = re.findall(r"\]\(" + re.escape(prefix) + r"#([^)]+)\)", source)
        assert links and set(links) <= anchors


def test_demo_is_offline(tmp_path, monkeypatch, capsys):
    def forbidden(*args, **kwargs):
        raise AssertionError("Demo must use only bundled events")

    for name in ("discover_latest", "list_sessions", "analyze", "load_policy"):
        monkeypatch.setattr(cli, name, forbidden)
    monkeypatch.setattr(replay, "iter_sessions", forbidden)
    monkeypatch.setattr(socket, "socket", forbidden)
    monkeypatch.setattr(subprocess, "Popen", forbidden)
    assert cli.main(["demo", "-o", str(tmp_path / "demo.html")]) == 0
    assert "Synthetic demo" in capsys.readouterr().out

def test_demo_machine_formats(capsys):
    import json

    assert cli.main(["demo", "--format", "json"]) == 0
    out = capsys.readouterr().out
    assert "Synthetic demo" not in out
    assert "Your own sessions:" not in out
    report = json.loads(out)
    assert report["schema_version"]
    assert report["summary"]["findings"] == 4

    assert cli.main(["demo", "--format", "sarif"]) == 0
    out = capsys.readouterr().out
    assert "Synthetic demo" not in out
    sarif = json.loads(out)
    assert sarif["version"] == "2.1.0"
    assert sarif["runs"][0]["results"]
