import io

import pytest
import zstandard

from agent_soc.cli import main
from agent_soc.engine import load_sessions
from agent_soc.parsers import bounded


@pytest.mark.parametrize("chunk", [1, 2, 64])
def test_universal_newlines_and_byte_boundaries(monkeypatch, chunk):
    monkeypatch.setattr(bounded, "CHUNK", chunk)
    monkeypatch.setattr(bounded, "MAX_LINE_BYTES", 3)
    data = "abc\r\n한\rx\nend".encode()
    monkeypatch.setattr(bounded, "MAX_FILE_BYTES", len(data))
    warnings = []
    assert list(bounded.lines(io.BytesIO(data), warnings)) == ["abc", "한", "x", "end"]
    assert not warnings
    assert list(bounded.lines(io.BytesIO("한x".encode()), warnings)) == []
    assert "line bytes" in warnings[0]


@pytest.mark.parametrize("kind", ["claude", "codex", "zst"])
@pytest.mark.parametrize("limit", ["line", "file"])
def test_partial_scan(tmp_path, monkeypatch, capsys, kind, limit):
    path = tmp_path / ("private.jsonl.zst" if kind == "zst" else "private.jsonl")
    record = (b'{"type":"assistant","message":{"content":[{"type":"tool_use","name":"Read","input":{}}]}}'
              if kind == "claude" else
              b'{"type":"response_item","payload":{"type":"function_call","name":"Read"}}')

    def write(data):
        path.write_bytes(zstandard.ZstdCompressor().compress(data) if kind == "zst" else data)

    if limit == "line":
        monkeypatch.setattr(bounded, "MAX_LINE_BYTES", len(record))
    else:
        monkeypatch.setattr(bounded, "MAX_FILE_BYTES", 2 * len(record) + 1)
    data = record + b"\n" + record
    write(data)
    sessions, warnings = load_sessions([path])
    assert not warnings and len(sessions[0].tool_calls) == 2
    write(data + b" " + b"\n" + record)
    sessions, warnings = load_sessions([path])
    assert len(sessions[0].tool_calls) == 1
    assert bounded.LIMIT_WARNING in warnings[0]
    assert main(["scan", "--strict-coverage", "--format", "json", str(path)]) == 1
    assert bounded.LIMIT_WARNING in capsys.readouterr().out


def test_first_line_limit(tmp_path, monkeypatch, capsys):
    path = tmp_path / "input.jsonl"
    monkeypatch.setattr(bounded, "MAX_LINE_BYTES", 10)
    path.write_bytes(b"x" * 1000000)
    sessions, warnings = load_sessions([path])
    assert not sessions and bounded.LIMIT_WARNING in warnings[0]
    # Nothing was parsed, so the CLI must say why instead of only "no transcripts".
    assert main(["scan", str(path)]) == 1
    output = capsys.readouterr()
    assert not output.out
    assert output.err.startswith(bounded.LIMIT_WARNING + " exceeded.")
    assert "no supported transcripts could be parsed" in output.err
