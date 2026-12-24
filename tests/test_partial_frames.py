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
