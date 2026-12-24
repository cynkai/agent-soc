"""File publication tests using only disposable synthetic transcripts."""

import json
from pathlib import Path

import pytest

from agent_soc import cli, replay


@pytest.fixture
def source(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    path = tmp_path / "private.jsonl"
    path.write_bytes((Path(__file__).parent / "fixtures/claude_code_clean.jsonl").read_bytes())
    return path


def scan(source, *args):
    return cli.main(["scan", str(source), "--quiet", *map(str, args)])


@pytest.mark.parametrize("alias", ["direct", "symlink", "hardlink"])
def test_scan_protects_directory_input(source, alias, capsys):
    dest = source.parent / "alias"
    if alias == "direct":
        dest = source
    elif alias == "symlink":
        dest.symlink_to(source)
    else:
        dest.hardlink_to(source)
    before = source.read_bytes()
    assert scan(source.parent, "--json", "first", "--md", dest) == 1
    assert source.read_bytes() == dest.read_bytes() == before
    assert not Path("first").exists()
    captured = capsys.readouterr()
    assert not captured.out and captured.err and "private" not in captured.err


def test_scan_protects_policy_and_distinct_reports(source):
    policy = Path(".agent-soc.toml")
    policy.write_text("# policy")
    assert scan(source, "--json", policy) == 1
    assert policy.read_text() == "# policy"
    assert scan(source, "--json", "out", "--md", source.parent / "out") == 1
    assert not Path("out").exists()


def test_scan_stages_both_before_replacing(source, capsys):
    dest = Path("old")
    dest.write_text("original")
    assert scan(source, "--json", dest, "--md", "private-dir") == 0
    assert json.loads(dest.read_text())["coverage"]["sessions"] == 1
    before = dest.read_bytes()
    assert scan(source, "--json", dest, "--md", "private-dir/file") == 1
    assert dest.read_bytes() == before
    assert "private-dir" not in capsys.readouterr().err


def test_interrupted_scan(source, monkeypatch):
    dest = Path("old")
    dest.write_text("original")

    def interrupt(*args):
        raise KeyboardInterrupt

    monkeypatch.setattr("os.replace", interrupt)
    assert scan(source, "--json", dest) == 130
    assert dest.read_text() == "original"
    assert set(source.parent.iterdir()) == {source, dest.absolute()}


@pytest.mark.parametrize("error,code", [(OSError, 2), (KeyboardInterrupt, 130)])
def test_replay_copy_failure(source, monkeypatch, error, code):
    original = replay.shutil.copyfileobj

    def fail_final_copy(src, dst, length):
        if isinstance(src, replay.tempfile.SpooledTemporaryFile) and not isinstance(
            dst, replay.tempfile.SpooledTemporaryFile
        ):
            dst.write("partial")
            raise error()
        original(src, dst, length)

    monkeypatch.setattr(replay.shutil, "copyfileobj", fail_final_copy)
    assert cli.main(["replay", "--demo", "-o", "private.html"]) == code
    assert list(source.parent.iterdir()) == [source]


def test_replay_concurrent_creation(source, monkeypatch):
    dest = Path("page.html")
    original = replay.os.link

    def race(temporary, destination):
        dest.write_text("other writer")
        original(temporary, destination)

    monkeypatch.setattr(replay.os, "link", race)
    assert cli.main(["replay", "--demo", "-o", str(dest)]) == 2
    assert dest.read_text() == "other writer"
    assert set(source.parent.iterdir()) == {source, dest.absolute()}


def test_second_report_encoding_failure(source, monkeypatch, capsys):
    Path("old").write_text("original")
    monkeypatch.setattr(cli, "report_to_markdown", lambda report: "private\ud800")
    assert scan(source, "--json", "old", "--md", "second") == 1
    assert Path("old").read_text() == "original"
    assert set(source.parent.iterdir()) == {source, Path("old").absolute()}
    assert "private" not in capsys.readouterr().err
