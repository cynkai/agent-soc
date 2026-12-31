import io
import json
import os
import sys
import time
from collections import Counter
from pathlib import Path

import pytest

from agent_soc.cli import main
from agent_soc.stats import _day, _lines

FIXTURE = Path(__file__).parent / "fixtures" / "claude_code_suspicious.jsonl"


@pytest.fixture
def sample(tmp_path):
    path = tmp_path / "PrivateMarker.jsonl"
    path.write_text(
        FIXTURE.read_text()
        .replace("sess-suspicious-0001", "PrivateSession")
        .replace("cat .env", "cat .env # PrivateSecret")
    )
    return path


def invoke(tmp_path, capsys, *options, code=0):
    assert main(["stats", "--claude-dir", str(tmp_path), *options]) == code
    out, err = capsys.readouterr()
    for marker in (
        str(tmp_path),
        "Private",
        "cat .env",
        "/Users/",
        "project/demo",
        "tu-01",
    ):
        assert marker not in out + err
    if code and not out:
        assert "agent-soc stats --help" in err
    return out


@pytest.mark.parametrize(
    "options", [["--no-config"], ["--policy-preset", "strict"], ["--config"]]
)
def test_scan_parity(tmp_path, sample, capsys, options):
    config = tmp_path / "PrivateConfig.toml"
    config.write_text('min_severity = "high"')
    if "--config" in options:
        options = [*options, str(config)]
    report = tmp_path / "report.json"
    baseline = tmp_path / "PrivateBaseline.json"
    assert (
        main(
            [
                "scan",
                str(sample),
                *options,
                "--json",
                str(report),
                "--write-baseline",
                str(baseline),
            ]
        )
        == 0
    )
    capsys.readouterr()
    scan = json.loads(report.read_text())
    data = json.loads(invoke(tmp_path, capsys, "--json", *options))
    for key in ("findings", "sessions_scanned", "tool_calls_analyzed", "by_severity"):
        assert data[key] == scan["summary"][key]
    assert data["by_rule"] == Counter(f["rule"] for f in scan["findings"])
    assert sum(data["by_day"].values()) == data["findings"] > 0
    assert data["high_or_critical_sessions"] == 1
    filtered = json.loads(
        invoke(tmp_path, capsys, "--json", *options, "--baseline", str(baseline))
    )
    assert filtered["baseline_suppressed"] == data["findings"]
    assert filtered["findings"] == filtered["high_or_critical_sessions"] == 0


def test_empty_and_cutoff(tmp_path, sample, capsys):
    midnight = int(time.mktime((2025, 1, 2, 0, 0, 0, -1, -1, -1)))
    os.utime(sample, (midnight, midnight))
    out = invoke(tmp_path, capsys, "--no-config")
    assert "No readable sessions" in out
    assert "Try --source all, a longer --since value, or a synthetic audit: agent-soc demo" in out
    assert "7d" in out
    assert "Sessions scanned: 1" in invoke(
        tmp_path, capsys, "--no-config", "--since", "2025-01-02"
    )
    out = invoke(tmp_path, capsys, "--no-config", "--since", "2025-01-03")
    assert "No readable sessions" in out
    assert "Try --source all" in out
    empty = tmp_path / "empty"
    empty.mkdir()
    assert (
        main(
            [
                "stats",
                "--no-config",
                "--source",
                "all",
                "--claude-dir",
                str(empty),
                "--codex-dir",
                str(empty),
                "--gemini-dir",
                str(empty),
                "--copilot-dir",
                str(empty),
                "--cline-dir",
                str(empty),
                "--opencode-db",
                str(empty / "missing.db"),
            ]
        )
        == 0
    )
    all_out, err = capsys.readouterr()
    assert "No readable sessions" in all_out
    assert "Try --source all" not in all_out
    assert "Try a longer --since value, or a synthetic audit: agent-soc demo" in all_out
    assert err == ""


def test_empty_until_hint(tmp_path, capsys):
    out = invoke(tmp_path, capsys, "--since", "30d", "--until", "2026-01-01", "--no-config")
    assert "No readable sessions" in out
    assert "Try --source all, a different --since/--until value, or a synthetic audit: agent-soc demo" in out
    assert "a longer --since value" not in out


@pytest.mark.skipif(not hasattr(time, "tzset"), reason="requires tzset")
def test_local_day():
    try:
        with pytest.MonkeyPatch.context() as patch:
            patch.setenv("TZ", "KST-9")
            time.tzset()
            assert _day("2025-01-01T14:59:59Z") == "2025-01-01"
            assert _day("2025-01-01T10:00:00-05:00") == "2025-01-02"
            assert _day("PrivateTimestamp") == "unknown"
    finally:
        time.tzset()


def test_coverage(tmp_path, sample, capsys):
    with sample.open("a") as file:
        file.write("\n{PrivateRecord\n")
    (tmp_path / "PrivateBad.jsonl").write_text("PrivateRecord\n")
    data = json.loads(invoke(tmp_path, capsys, "--json", "--no-config", code=1))
    assert data["partial_sessions"] == data["skipped_files"] == 1
    assert data["sessions_scanned"] == 1


@pytest.mark.parametrize(
    "flag", ["--source", "--config", "--baseline", "--since", "--Private"]
)
def test_errors(tmp_path, capsys, flag):
    assert not invoke(tmp_path, capsys, flag, "PrivateMarker", code=1)


def test_ascii(tmp_path, sample, monkeypatch):
    stream = io.TextIOWrapper(io.BytesIO(), encoding="ascii")
    monkeypatch.setattr(sys, "stdout", stream)
    assert main(["stats", "--claude-dir", str(tmp_path), "--no-config"]) == 0
    stream.flush()
    text = stream.buffer.getvalue().decode("ascii")
    assert "###" in text and "Private" not in text
    assert max(map(len, text.splitlines())) <= 80


def test_all_sources(tmp_path, sample, capsys, monkeypatch):
    from agent_soc.catalog import SOURCES
    from agent_soc.cli import build_parser

    monkeypatch.setenv("HOME", str(tmp_path))
    codex = tmp_path / "codex"
    codex.mkdir()
    (codex / "rollout-Private.jsonl").write_text(
        json.dumps(
            {
                "type": "session_meta",
                "payload": {"id": "PrivateId", "cwd": "/PrivateProject"},
            }
        )
        + "\n"
    )
    options = ["--source", "all", "--no-config"]
    args = build_parser().parse_args(["stats"])
    for key in args.source_roots:
        if key != "claude_dir":
            options.extend(
                [
                    "--" + key.replace("_", "-"),
                    str(codex if key == "codex_dir" else tmp_path / key),
                ]
            )
    result = json.loads(invoke(tmp_path, capsys, *options, "--json"))
    assert set(result["by_agent"]) == {"claude-code", "codex"} <= set(SOURCES)
    assert result["sessions_scanned"] == 2
    text = invoke(tmp_path, capsys, *options)
    assert "Source: all" in text
    assert "claude-code" in text and "codex" in text


def test_text_order(tmp_path, sample, capsys):
    text = invoke(tmp_path, capsys, "--no-config")
    sections = text.split("  Severity\n")[1]
    levels, rest = sections.split("  Rule\n")
    assert [line.split()[0] for line in levels.splitlines()] == [
        "critical",
        "high",
        "medium",
        "low",
        "info",
    ]
    rules = rest.split("  Local day\n")[0].splitlines()
    pairs = [(int(count), rule) for rule, count in (line.split() for line in rules)]
    assert len(set(count for count, _ in pairs)) > 1
    assert pairs == sorted(pairs, key=lambda pair: (-pair[0], pair[1]))


def test_text_output_shows_default_source(tmp_path, sample, capsys):
    out = invoke(tmp_path, capsys, "--no-config")
    lines = out.splitlines()
    period = next(i for i, line in enumerate(lines) if line.startswith("Period:"))
    assert lines[period + 1] == "Source: claude-code"
    assert lines[period + 2].startswith("Skipped files:")


def test_text_output_source_line_follows_source_flag(tmp_path, capsys):
    codex_dir = tmp_path / "codex"
    codex_dir.mkdir()
    out = invoke(
        tmp_path,
        capsys,
        "--no-config",
        "--source",
        "codex",
        "--codex-dir",
        str(codex_dir),
    )
    assert "Source: codex" in out


def test_lines_source_falls_back_when_key_missing():
    data = {
        "since": "7d",
        "until": None,
        "start_date": "2026-01-08",
        "end_date": "2026-01-15",
        "skipped_files": 0,
        "sessions_scanned": 0,
    }
    lines = list(_lines(data))
    assert lines[0].startswith("Period:")
    assert lines[1] == "Source: unknown"
    assert lines[2] == "Skipped files: 0"


def test_html_output_does_not_leak_path(tmp_path, sample, capsys):
    out_path = tmp_path / "stats.html"
    assert main(["stats", "--claude-dir", str(tmp_path), "--no-config", "--html", str(out_path)]) == 0
    out, err = capsys.readouterr()
    assert "Offline stats page saved. Open the HTML file locally." in out
    assert str(out_path) not in out
    assert err == ""
    assert out_path.exists()
