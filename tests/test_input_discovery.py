import os
from pathlib import Path

import pytest

from agent_soc.engine import discover_latest, expand_inputs


def test_overlapping_inputs_keep_first_alias_and_distinct_files(tmp_path):
    first = tmp_path / "a" / "session.jsonl"
    second = tmp_path / "b" / first.name
    for path in (second, first):
        path.parent.mkdir()
        path.write_text("{}\n")
    alias = tmp_path / "alias.jsonl"
    alias.hardlink_to(first)
    link = tmp_path / "link.jsonl"
    link.symlink_to(first)
    paths = [alias, tmp_path, first.parent, link, second]
    assert expand_inputs(list(map(str, paths))) == [alias, second]


def test_latest_alias_does_not_consume_another_slot(tmp_path):
    older = tmp_path / "a.jsonl"
    newest = tmp_path / "b.jsonl"
    alias = tmp_path / "c.jsonl"
    for path in (newest, older):
        path.touch()
        os.utime(path, (100, 100))
    alias.hardlink_to(newest)
    assert discover_latest(claude_dir=tmp_path) == [older, alias]
    os.utime(newest, (200, 200))
    assert discover_latest(claude_dir=tmp_path)[:2] == [alias, older]


def test_non_files_cannot_hide_empty_directory(tmp_path):
    (tmp_path / "opencode.db").mkdir()
    (tmp_path / "broken.jsonl").symlink_to(tmp_path / "missing")
    with pytest.raises(FileNotFoundError, match="no supported transcripts"):
        expand_inputs([str(tmp_path)])


def test_latest_skips_inaccessible_entry(tmp_path, monkeypatch):
    denied = tmp_path / "denied.jsonl"
    valid = tmp_path / "valid.jsonl"
    denied.touch()
    valid.touch()
    original = Path.stat

    def stat(path, *args, **kwargs):
        if path == denied:
            raise PermissionError
        return original(path, *args, **kwargs)

    monkeypatch.setattr(Path, "stat", stat)
    assert discover_latest(claude_dir=tmp_path) == [valid]


def test_loop_and_unrelated_files_do_not_hide_valid_input(tmp_path):
    loop = tmp_path / "loop.jsonl"
    loop.symlink_to(loop)
    (tmp_path / "backup.db").touch()
    valid = tmp_path / "valid.jsonl.zst"
    valid.touch()
    assert expand_inputs([str(tmp_path)]) == [valid]
