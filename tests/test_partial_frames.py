import json

import pytest
import zstandard

from agent_soc.cli import main
from agent_soc.parsers import bounded

CALL = b'{"type":"response_item","payload":{"type":"function_call","name":"Read"}}\n'


@pytest.mark.parametrize("damage", ["checksum", "garbage", "header", "body", "limit", "none"])
def test_mixed_frame_coverage(tmp_path, monkeypatch, capsys, damage):
    plain = tmp_path / "good.jsonl"
    plain.write_bytes(CALL)
    path = tmp_path / "private.jsonl.zst"
    frame = zstandard.ZstdCompressor(write_checksum=True).compress(CALL)
    suffix = {"checksum": frame[:-1], "garbage": b"garbage", "header": frame[:2],
              "body": frame[:15]}.get(damage, frame)
    path.write_bytes(frame + suffix)
    if damage == "limit":
        monkeypatch.setattr(bounded, "MAX_FILE_BYTES", len(CALL))
    args = ["scan", "--summary", "--strict-coverage", str(tmp_path)]
    assert main(args) == int(damage != "none")
    summary = json.loads(capsys.readouterr().out)
    assert summary["sessions"] == 2 and summary["skipped_files"] == 0
    assert summary["tool_calls"] == (3 if damage in ("none", "checksum") else 2)
    assert summary["partial_records"] == summary["incomplete"] == (damage != "none")
    path.with_name("broken.jsonl.zst").write_bytes(frame[:2])
    assert main(args) == 1
    mixed = json.loads(capsys.readouterr().out)
    assert mixed["skipped_files"] == 1 and mixed["incomplete"]
    assert mixed["partial_records"] == summary["partial_records"]


@pytest.mark.parametrize("prefix", [b"", CALL])
@pytest.mark.parametrize("complete_json", [True, False])
def test_truncated_checksum_without_final_newline(tmp_path, capsys, prefix, complete_json):
    path = tmp_path / "private-name.jsonl.zst"
    last = CALL.rstrip().replace(b'Read', b'private-tool')
    frame = zstandard.ZstdCompressor(write_checksum=True).compress(
        prefix + (last if complete_json else last[:-1])
    )
    path.write_bytes(frame[:-1])
    assert main(["scan", "--summary", "--strict-coverage", str(path)]) == 1
    captured = capsys.readouterr()
    assert "private-" not in captured.out + captured.err
    summary = json.loads(captured.out)
    expected = int(bool(prefix)) + int(complete_json)
    assert summary["tool_calls"] == expected
    assert summary["skipped_files"] == int(not expected)
    assert summary["partial_records"] == bool(expected)
    assert summary["incomplete"]
