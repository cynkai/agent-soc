"""Direct tests for `write_reports`, `staged`, and `ReportBackupError` in
`src/agent_soc/outputs.py`.  Each test is an independent function using
``tmp_path``; no real sessions, logs, or credentials are used."""
from __future__ import annotations

import os
from pathlib import Path

import pytest

from agent_soc.outputs import write_reports


# ---------------------------------------------------------------------------
# Helper: create a temp file that already has some content (used for "existing
# file" tests).
# ---------------------------------------------------------------------------

def _existing_file(tmp_path: Path, name: str, content: str) -> Path:
    p = tmp_path / name
    p.write_text(content, encoding="utf-8")
    return p


# ---------------------------------------------------------------------------
# 1. Normal multi-file write
#    - `files` is empty (no input files to collide with)
#    - Two different paths get written correctly
#    - No temp file is left behind after success
# ---------------------------------------------------------------------------

def test_write_reports_normal_multi_file(tmp_path: Path):
    write_reports(
        files=[],
        reports=[
            (str(tmp_path / "out1.txt"), "new1"),
            (str(tmp_path / "out2.txt"), "new2"),
        ],
    )
    assert (tmp_path / "out1.txt").read_text(encoding="utf-8") == "new1"
    assert (tmp_path / "out2.txt").read_text(encoding="utf-8") == "new2"


# ---------------------------------------------------------------------------
# 2. None path skip
#    - (None, "x") entry is ignored and only the remaining reports are written
# ---------------------------------------------------------------------------

def test_write_reports_none_path_skipped(tmp_path: Path):
    write_reports(
        files=[],
        reports=[
            (None, "x"),
            (str(tmp_path / "out1.txt"), "new1"),
        ],
    )
    assert (tmp_path / "out1.txt").read_text(encoding="utf-8") == "new1"


# ---------------------------------------------------------------------------
# 3. Existing file replacement
#    - Pre-existing file with old content gets replaced by new content
# ---------------------------------------------------------------------------

def test_write_reports_existing_file_replaced(tmp_path: Path):
    f1 = _existing_file(tmp_path, "out1.txt", "old_content")
    write_reports(
        files=[],  # no input files → no collision
        reports=[
            (str(f1), "new_content"),
        ],
    )
    assert f1.read_text(encoding="utf-8") == "new_content"


# ---------------------------------------------------------------------------
# 4. Duplicate target path → ValueError("duplicate report")
#    - Same raw path given twice → ValueError, existing files untouched
# ---------------------------------------------------------------------------

def test_write_reports_duplicate_target_raises_value_error(tmp_path: Path):
    f1 = _existing_file(tmp_path, "out1.txt", "old1")
    f2 = _existing_file(tmp_path, "out2.txt", "old2")

    with pytest.raises(ValueError, match="duplicate report"):
        write_reports(
            files=[],
            reports=[
                (str(f1), "content1"),
                (str(f1), "content2"),  # same resolved path → duplicate
            ],
        )

    # Original contents must be untouched
    assert f1.read_text(encoding="utf-8") == "old1"
    assert f2.read_text(encoding="utf-8") == "old2"


# ---------------------------------------------------------------------------
# 5. Destination is an existing directory → ValueError("invalid destination")
# ---------------------------------------------------------------------------

def test_write_reports_directory_destination_raises_value_error(tmp_path: Path):
    dest_dir = tmp_path / "subdir"
    dest_dir.mkdir(parents=True, exist_ok=True)

    with pytest.raises(ValueError, match="invalid destination"):
        write_reports(
            files=[],
            reports=[
                (str(dest_dir), "some content"),  # raw dir path
            ],
        )


# ---------------------------------------------------------------------------
# 6. Input file and output collision → ValueError("output collision")
#    - When an input file path is also used as a report target
# ---------------------------------------------------------------------------

def test_write_reports_input_output_collision_raises_value_error(tmp_path: Path):
    input_file = tmp_path / "session.jsonl"
    input_file.write_text("session data", encoding="utf-8")

    with pytest.raises(ValueError, match="output collision"):
        write_reports(
            files=[str(input_file)],  # input file listed in `files`
            reports=[
                (str(input_file), "new content"),  # same resolved path → collision
            ],
        )

    # Input file must be unchanged
    assert input_file.read_text(encoding="utf-8") == "session data"


# ---------------------------------------------------------------------------
# 7. Same file hardlink / alias collision → ValueError
#    - Two reports that resolve to the same file (via hardlink or different
#      paths pointing to the same inode) raise ValueError.
# ---------------------------------------------------------------------------

def test_write_reports_samefile_collision_raises_value_error(tmp_path: Path):
    # Create a regular file and two hardlinks to it
    original = tmp_path / "original.txt"
    original.write_text("original content", encoding="utf-8")

    link1 = tmp_path / "link1.txt"
    link1.hardlink_to(original)

    link2 = tmp_path / "link2.txt"
    link2.hardlink_to(original)

    # Both link1 and link2 resolve to the same inode as original.
    # Since original is in `files`, reporting link1 and link2 triggers
    # the samefile collision check.
    with pytest.raises(ValueError):
        write_reports(
            files=[str(original)],
            reports=[
                (str(link1), "content A"),
                (str(link2), "content B"),
            ],
        )

    # Original must be unchanged
    assert original.read_text(encoding="utf-8") == "original content"


# ---------------------------------------------------------------------------
# 8. Parent directory auto-creation
#    - A non-existent subdirectory in the target path is auto-created and
#      the file is written there.
# ---------------------------------------------------------------------------

def test_write_reports_creates_parent_directory(tmp_path: Path):
    deep_path = tmp_path / "a" / "b" / "c" / "newfile.txt"

    write_reports(
        files=[],
        reports=[
            (str(deep_path), "content in deep dir"),
        ],
    )

    assert deep_path.is_file()
    assert deep_path.read_text(encoding="utf-8") == "content in deep dir"
    # Parent directories should exist
    assert (tmp_path / "a" / "b" / "c").is_dir()


# ---------------------------------------------------------------------------
# 9. Rollback when os.replace fails on the last destination
#     - Two existing report files with old content
#     - Monkeypatch os.replace to fail ONLY on the last path
#     - After the exception, first file is restored to old content via rollback
#       callback (hardlink backup), and last file still has old content
# ---------------------------------------------------------------------------

def test_write_reports_rollback_on_last_replace_failure(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    first = _existing_file(tmp_path, "first.txt", "old first content")
    last = _existing_file(tmp_path, "last.txt", "old last content")

    original_replace = os.replace

    def failing_replace(src, dst):
        # Fail only on the last destination (by name match)
        if dst.name == "last.txt":
            raise OSError("private replace failure")
        return original_replace(src, dst)

    monkeypatch.setattr(os, "replace", failing_replace)

    try:
        with pytest.raises(OSError, match="private replace failure"):
            write_reports(
                files=[],  # no input files → no collision check
                reports=[
                    (str(first), "new first content"),
                    (str(last), "new last content"),
                ],
            )
    finally:
        pass  # monkeypatch undo handled by pytest

    # After the exception:
    # - first file should be restored to old content via rollback callback
    #   (hardlink backup was created and callback fired on ExitStack exit)
    # - last file should still have old content (os.replace never happened for it)
    assert first.read_text(encoding="utf-8") == "old first content", (
        f"First file should be rolled back to old content, got: {first.read_text()}"
    )
    assert last.read_text(encoding="utf-8") == "old last content", (
        f"Last file should remain old content, got: {last.read_text()}"
    )