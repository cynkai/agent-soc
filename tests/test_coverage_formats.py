import json
import os

import pytest

from agent_soc.cli import main
from agent_soc.parsers.bounded import LIMIT_WARNING


@pytest.mark.parametrize("partial,skipped,empty", [
    (False, False, False), (True, False, False), (False, True, False),
    (False, False, True), (True, True, True),
])
def test_coverage_across_reports(tmp_path, monkeypatch, capsys, partial, skipped, empty):
    monkeypatch.chdir(tmp_path)
    name = "skipped example.jsonl"
    call = b'{"type":"response_item","payload":{"type":"function_call","name":"Read"}}\n'
    (tmp_path / name).write_bytes(call + (b"bad\n" if partial else b""))
    paths = [name]
    if skipped:
        paths.append("bad.jsonl")
        (tmp_path / paths[-1]).write_text("bad")
    if empty:
        paths.append("empty.jsonl")
        (tmp_path / paths[-1]).write_text('{"type":"session_meta","payload":{}}')
    incomplete = partial or skipped or empty
    assert main(["scan", "--summary", *paths]) == int(skipped)
    counts = json.loads(capsys.readouterr().out)
    assert main(["scan", "--strict-coverage", "--format", "json",
                 "--md", "audit.md", *paths]) == int(incomplete)
    report = json.loads(capsys.readouterr().out)
    expected = dict(sessions=1 + empty, sessions_without_tool_calls=int(empty),
                    tool_calls=1, partial_records=partial, skipped_files=int(skipped),
                    incomplete=incomplete)
    assert report["coverage"] == expected == {key: counts[key] for key in expected}
    md = (tmp_path / "audit.md").read_text()
    assert f"Audit coverage: **{'incomplete' if incomplete else 'complete'}**" in md
    assert f"Skipped files: **{int(skipped)}**" in md
    assert f"Partial records: **{'yes' if partial else 'no'}**" in md


def test_filename_cannot_trigger_read_limit(tmp_path, capsys):
    path = tmp_path / (LIMIT_WARNING + ".jsonl")
    if os.name == "nt":
        pytest.skip("Windows filenames exclude colons")
    path.write_text('{"type":"session_meta","payload":{}}\nbad')
    assert main(["scan", "--format", "json", str(path)]) == 0
    output = capsys.readouterr()
    assert LIMIT_WARNING not in output.err
    assert not any(LIMIT_WARNING in w for w in json.loads(output.out)["warnings"])
