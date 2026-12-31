import pytest

from agent_soc.cli import main


@pytest.mark.parametrize("provider,flag", [
    ("claude-code", "--claude-dir"), ("codex", "--codex-dir"), ("opencode", "--opencode-db")
])
def test_missing_root(tmp_path, capsys, provider, flag):
    args = ["--source", provider, flag, str(tmp_path / "PRIVATE")]
    assert main(["sessions", *args]) == 0
    assert flag in capsys.readouterr().out
    assert main(["scan", "--latest", *args]) == 1
    out, err = capsys.readouterr()
    assert not out and flag in err and "PRIVATE" not in err


@pytest.mark.parametrize("suffix,data", [
    ("jsonl", None), ("jsonl", b""), ("jsonl", b"SECRET"), ("db", b"SECRET")
])
def test_bad_input(tmp_path, capsys, suffix, data):
    path = tmp_path / f"PRIVATE.{suffix}"
    if data is not None:
        path.write_bytes(data)
    assert main(["scan", str(path), "--format", "json"]) == 1
    out, err = capsys.readouterr()
    assert not out and "Check" in err
    assert "PRIVATE" not in err and "SECRET" not in err
