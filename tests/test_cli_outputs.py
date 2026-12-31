"""File publication tests using only disposable synthetic transcripts."""

import errno
import json
import os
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

def test_scan_text_no_findings_includes_format_footer(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    path = Path(__file__).parent / "fixtures/claude_code_clean.jsonl"
    assert cli.main(["scan", str(path), "--format", "text", "--no-config"]) == 0
    out = capsys.readouterr().out
    assert "No findings. That does not prove that a session was safe." in out
    assert "Leads to check, not proof. See --format md or --format html" in out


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


def test_scan_writes_sarif_report(source):
    rc = scan(source, "--sarif", "out.sarif")
    assert rc == 0
    sarif = json.loads(Path("out.sarif").read_text())
    assert sarif["version"] == "2.1.0"
    run = sarif["runs"][0]
    assert run["tool"]["driver"]["name"] == "agent-soc"
    assert run["results"] == []


def test_scan_format_sarif_stdout(source, capsys):
    rc = cli.main(["scan", str(source), "--format", "sarif"])
    assert rc == 0
    out = capsys.readouterr().out
    sarif = json.loads(out)
    assert sarif["version"] == "2.1.0"
    assert sarif["runs"][0]["results"] == []


def test_scan_sarif_output_protects_input_collision(source, capsys):
    before = source.read_bytes()
    assert scan(source.parent, "--sarif", source) == 1
    assert source.read_bytes() == before
    captured = capsys.readouterr()
    assert not captured.out and "private" not in captured.err


@pytest.mark.parametrize("failure", [OSError, PermissionError, NotImplementedError, None])
def test_unavailable_replay_link_is_private_and_actionable(source, monkeypatch, capsys, failure):
    def deny(temporary, destination):
        assert Path(temporary).stat().st_size > 0
        assert not destination.exists()
        raise failure("private filesystem detail")

    if failure is None:
        monkeypatch.delattr(replay.os, "link")
    else:
        monkeypatch.setattr(replay.os, "link", deny)
    assert cli.main(["replay", "--demo", "-o", "private.html"]) == 2
    captured = capsys.readouterr()
    assert not captured.out
    assert "hard links" in captured.err and "-o" in captured.err
    assert "private" not in captured.err and "tool calls" not in captured.err
    assert list(source.parent.iterdir()) == [source]


@pytest.mark.parametrize("command", ["replay", "demo"])
def test_replay_help_explains_output_requirements(command, capsys):
    with pytest.raises(SystemExit) as exit_info:
        cli.main([command, "--help"])
    assert exit_info.value.code == 0
    help_text = " ".join(capsys.readouterr().out.split())
    assert "hard links" in help_text and "new file" in help_text


@pytest.mark.skipif(replay.os.name != "posix", reason="POSIX mode bits")
def test_published_replay_keeps_private_permissions(source):
    dest = Path("page.html")
    assert cli.main(["replay", "--demo", "-o", str(dest)]) == 0
    assert dest.stat().st_mode & 0o077 == 0
    assert dest.stat().st_nlink == 1


@pytest.mark.parametrize("error,code", [(OSError, 1), (KeyboardInterrupt, 130)])
def test_scan_rolls_back_late_publication_failure(source, monkeypatch, capsys, error, code):
    first = source.parent / "existing"
    first.write_bytes(b"old json")
    last = source.parent / "private.sarif"
    last.write_bytes(b"old sarif")
    replace = os.replace

    def fail_last(src, dst):
        if dst == last:
            raise error("private failure")
        replace(src, dst)

    monkeypatch.setattr(os, "replace", fail_last)
    assert scan(source, "--json", first, "--md", "new", "--sarif", last) == code
    assert first.read_bytes() == b"old json"
    assert last.read_bytes() == b"old sarif"
    assert set(source.parent.iterdir()) == {source, first, last}
    assert "private" not in capsys.readouterr().err


def test_scan_rollback_preserves_concurrent_replacement(source, monkeypatch):
    first = source.parent / "existing"
    first.write_text("original")
    replace = os.replace

    def race(src, dst):
        if dst.name == "last":
            other = source.parent / "other"
            other.write_text("other writer")
            replace(other, first)
            raise OSError
        replace(src, dst)

    monkeypatch.setattr(os, "replace", race)
    assert scan(source, "--json", first, "--md", "last") == 1
    assert first.read_text() == "other writer"
    assert set(source.parent.iterdir()) == {source, first}


@pytest.mark.parametrize("reason", [errno.ENOTSUP, errno.EPERM])
def test_scan_without_hard_links(source, monkeypatch, capsys, reason):
    first = source.parent / "first"
    existing = source.parent / "private-report"
    existing.write_bytes(b"original")
    existing.chmod(0o600)
    before = existing.stat()

    def reject_link(*args, **kwargs):
        raise OSError(reason, "private failure")

    monkeypatch.setattr(Path, "hardlink_to", reject_link)
    assert scan(source, "--json", first, "--md", existing, "--sarif", "last") == 1
    assert existing.read_bytes() == b"original"
    assert os.path.samestat(before, existing.stat())
    assert existing.stat().st_mode == before.st_mode
    assert set(source.parent.iterdir()) == {source, existing}
    captured = capsys.readouterr()
    assert not captured.out and "private" not in captured.err
    assert "hard link" in captured.err and "one file per scan" in captured.err

    assert scan(source, "--json", first, "--md", existing) == 0
    assert first.is_file() and existing.read_bytes() != b"original"
    assert scan(source, "--json", first) == 0
