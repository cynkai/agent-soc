import re
import socket
import subprocess
from collections import Counter
from pathlib import Path

from agent_soc import cli, replay

ROOT = Path(__file__).resolve().parents[1]


def test_demo_evidence(tmp_path, capsys):
    out = tmp_path / "replay.html"
    assert cli.main(["demo", "-o", str(out)]) == 0
    report = capsys.readouterr().out
    page = out.read_text(encoding="utf-8")
    assert page == (ROOT / "docs/demo.html").read_text(encoding="utf-8")
    guide = (ROOT / "docs/investigate.md").read_text(encoding="utf-8")
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    calls = replay.demo().tool_calls
    assert [c.tool_name for c in calls[2:]] == ["Edit", "Read", "Bash", "Bash"]
    assert len(calls) == 6 and "6 synthetic calls" in readme
    rows = re.findall(r"\| (\d+) \| (\w+) \| `(\w+)` \| (\d+|—) \|", guide)
    assert len(rows) == 3 and "3 findings" in readme
    for (line, level), count in Counter(row[:2] for row in rows).items():
        assert f"{count} {level.lower()} at line {line}" in readme
    steps = re.findall(r'data-step="(\d+)">L(\d+)', page)
    assert [int(line) for _, line in steps] == [3, 4, 5]
    for index, line in steps:
        assert calls[int(index)].line == int(line)
    sections = report.split("### [")[1:]
    assert len(sections) == len(rows)
    for (line, level, rule, related), section in zip(rows, sections):
        assert section.startswith(level.upper() + "]") and rule in section.splitlines()[0]
        locations = [line] if related == "—" else [line, related]
        assert re.findall(r"`demo\.jsonl:(\d+)`", section) == locations
        if related != "—":
            assert f"Related: S1 L{related}" in page
    shortcuts = re.findall(r'data-event="(\d+)" data-level="(\w+)">S1 L(\d+) · (\w+)', page)
    assert [(line, level.title(), rule) for _, level, line, rule in shortcuts] == [
        row[:3] for row in rows
    ]
    for index, _, line, _ in shortcuts:
        assert calls[int(index)].line == int(line)


def test_walkthrough_links():
    guide = (ROOT / "docs/investigate.md").read_text(encoding="utf-8")
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    assert re.search(r"\]\([^)]*docs/investigate\.md\)", readme)
    assert "agent-soc demo -o replay.html" in readme
    assert guide.count("<details>") == guide.count("</details>") == 4
    for source, target, prefix in [(guide, guide, ""), (guide, readme, "../README.md")]:
        headings = re.findall(r"^## (.+)$", target, re.M)
        anchors = {title.lower().replace(" ", "-") for title in headings}
        links = re.findall(r"\]\(" + re.escape(prefix) + r"#([^)]+)\)", source)
        assert links and set(links) <= anchors


def test_demo_is_offline(tmp_path, monkeypatch, capsys):
    def forbidden(*args, **kwargs):
        raise AssertionError("Demo must use only bundled events")

    for name in ("discover_latest", "list_sessions", "analyze", "load_policy"):
        monkeypatch.setattr(cli, name, forbidden)
    monkeypatch.setattr(replay, "load_sessions", forbidden)
    monkeypatch.setattr(socket, "socket", forbidden)
    monkeypatch.setattr(subprocess, "Popen", forbidden)
    assert cli.main(["demo", "-o", str(tmp_path / "demo.html")]) == 0
    assert "Synthetic demo" in capsys.readouterr().out
