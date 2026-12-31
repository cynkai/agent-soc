"""Exercise benchmark reporting with tiny synthetic transcripts."""

import json

import pytest

from agent_soc.parsers import bounded

pytest.importorskip("resource")
from scripts import bench_sessions as bench


@pytest.mark.parametrize("stages", ["parse,rules,replay", "rules", "replay"])
def test_partial_read_invalidates_benchmark(tmp_path, monkeypatch, capsys, stages):
    path = tmp_path / "synthetic_8.jsonl"
    bench.generate(path, 8)
    records = path.read_bytes().splitlines(keepends=True)
    monkeypatch.setattr(bounded, "MAX_FILE_BYTES", sum(map(len, records[:4])))
    assert bench.main(["--events", "8", "--dir", str(tmp_path), "--stages", stages,
                       "--json", "--keep"]) == 1
    output = capsys.readouterr()
    report = json.loads(output.out)
    assert report["complete"] is False
    assert (report["requested_events"], report["events"], report["tool_calls"]) == (8, 4, 2)
    assert bounded.LIMIT_WARNING in report["warnings"][0]
    assert "parsed 4/8 events" in output.err
    assert [s["stage"] for s in report["stages"]] == (["parse"] if "parse" in stages else [])


@pytest.mark.parametrize("events", [2, 7, 8])
def test_exact_limit_runs_all_stages(tmp_path, monkeypatch, capsys, events):
    path = tmp_path / f"synthetic_{events}.jsonl"
    bench.generate(path, events)
    monkeypatch.setattr(bounded, "MAX_FILE_BYTES", path.stat().st_size)
    assert bench.main(["--events", str(events), "--dir", str(tmp_path), "--json"]) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["complete"] and not report["warnings"]
    assert report["events"] == events
    assert report["tool_calls"] == events // 2
    assert tuple(s["stage"] for s in report["stages"]) == bench.STAGES


def test_short_reused_fixture_without_warnings(tmp_path, capsys):
    bench.generate(tmp_path / "synthetic_8.jsonl", 7)
    assert bench.main(["--events", "8", "--dir", str(tmp_path)]) == 1
    output = capsys.readouterr().out
    assert "parsed 7/8 events, 3/4 tool calls" in output
    assert "Incomplete benchmark" in output


def test_prompt_only_replay_requires_a_tool_call(capsys):
    with pytest.raises(SystemExit) as error:
        bench.main(["--events", "1"])
    assert error.value.code == 2
    assert "replay requires" in capsys.readouterr().err


def test_warning_invalidates_matching_counts(tmp_path, capsys):
    path = tmp_path / "synthetic_8.jsonl"
    bench.generate(path, 8)
    with path.open("a") as stream:
        stream.write("{\n")
    assert bench.main(["--events", "8", "--dir", str(tmp_path), "--json"]) == 1
    report = json.loads(capsys.readouterr().out)
    assert report["events"] == 8 and report["tool_calls"] == 4
    assert not report["complete"] and report["warnings"]
