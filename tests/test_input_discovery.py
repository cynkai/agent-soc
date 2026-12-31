import os
from pathlib import Path

import pytest

from agent_soc.engine import analyze, discover_latest, expand_inputs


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

from agent_soc.catalog import (
    discover_claude_sessions,
    discover_codex_sessions,
    resolve_opencode_db_paths,
    list_sessions,
)
from agent_soc.engine import load_sessions


def test_expand_inputs_skips_symlinked_file_outside_root(tmp_path):
    root = tmp_path / "root"
    outside = tmp_path / "outside"
    root.mkdir()
    outside.mkdir()
    secret = outside / "secret.jsonl"
    secret.write_text('{"type":"session_meta","payload":{"id":"SECRET"},"secret":"TOPSECRET"}\n')
    ok = root / "ok.jsonl"
    ok.write_text('{"type":"session_meta","payload":{"id":"ok"}}\n')
    (root / "leak.jsonl").symlink_to(secret)

    paths = expand_inputs([str(root)])
    assert paths == [ok]

    sessions, warnings = load_sessions(paths)
    assert [s.session_id for s in sessions] == ["ok"]
    assert not any("SECRET" in w or "TOPSECRET" in w for w in warnings)


def test_expand_inputs_skips_symlinked_dir_outside_root(tmp_path):
    root = tmp_path / "root"
    outside = tmp_path / "outside"
    root.mkdir()
    outside.mkdir()
    (outside / "secret.jsonl").write_text('{"type":"session_meta","payload":{"id":"SECRET"}}\n')
    ok = root / "ok.jsonl"
    ok.write_text('{"type":"session_meta","payload":{"id":"ok"}}\n')
    (root / "linked").symlink_to(outside)
    nested = root / "nested"
    nested.mkdir()
    (nested / "deep").symlink_to(outside)

    assert expand_inputs([str(root)]) == [ok]


def test_expand_inputs_skips_broken_symlink_in_dir(tmp_path):
    (tmp_path / "broken.jsonl").symlink_to(tmp_path / "missing.jsonl")
    ok = tmp_path / "ok.jsonl"
    ok.write_text('{"type":"session_meta","payload":{"id":"ok"}}\n')
    assert expand_inputs([str(tmp_path)]) == [ok]


def test_expand_inputs_skips_unreadable_entry(tmp_path, monkeypatch):
    denied = tmp_path / "denied.jsonl"
    ok = tmp_path / "ok.jsonl"
    denied.write_text("{}\n")
    ok.write_text("{}\n")
    original = Path.stat

    def fake_stat(self, *a, **k):
        if self.name == "denied.jsonl":
            raise PermissionError("denied")
        return original(self, *a, **k)

    monkeypatch.setattr(Path, "stat", fake_stat)
    assert expand_inputs([str(tmp_path)]) == [ok]


def test_discover_claude_skips_symlink_outside_root(tmp_path):
    root = tmp_path / "claude"
    outside = tmp_path / "outside"
    root.mkdir()
    outside.mkdir()
    (outside / "secret.jsonl").write_text('{"secret":"TOPSECRET"}\n')
    ok = root / "ok.jsonl"
    ok.write_text("{}\n")
    (root / "leak.jsonl").symlink_to(outside / "secret.jsonl")
    (root / "leakdir").symlink_to(outside)
    assert discover_claude_sessions(root) == [ok]


def test_discover_codex_skips_symlink_outside_root(tmp_path):
    root = tmp_path / "codex"
    outside = tmp_path / "outside"
    root.mkdir()
    outside.mkdir()
    (outside / "secret.jsonl").write_text('{"secret":"TOPSECRET"}\n')
    ok = root / "ok.jsonl"
    ok.write_text("{}\n")
    (root / "leak.jsonl").symlink_to(outside / "secret.jsonl")
    (root / "leakdir").symlink_to(outside)
    assert discover_codex_sessions(root) == [ok]


def test_resolve_opencode_db_skips_symlink_outside_root(tmp_path):
    root = tmp_path / "opencode"
    outside = tmp_path / "outside"
    root.mkdir()
    outside.mkdir()
    ok = root / "ok.db"
    ok.write_text("ok")
    (outside / "secret.db").write_text("secret")
    (root / "leak.db").symlink_to(outside / "secret.db")
    (root / "leakdir").symlink_to(outside)
    assert resolve_opencode_db_paths(root) == [ok]


def test_list_sessions_skips_symlink_outside_root(tmp_path):
    claude = tmp_path / "claude"
    outside = tmp_path / "outside"
    claude.mkdir()
    outside.mkdir()
    (outside / "secret.jsonl").write_text("{}\n")
    (claude / "ok.jsonl").write_text("{}\n")
    (claude / "leak.jsonl").symlink_to(outside / "secret.jsonl")
    rows = list_sessions(str(claude), source="claude-code")
    assert len(rows) == 1
    assert rows[0]["transcript"].endswith("ok.jsonl")


def test_expand_inputs_rejects_symlinked_dir_root_outside(tmp_path):
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "secret.jsonl").write_text('{"type":"session_meta","payload":{"id":"SECRET"}}\n')
    root_link = tmp_path / "rootlink"
    root_link.symlink_to(outside)
    with pytest.raises(FileNotFoundError):
        expand_inputs([str(root_link)])


def test_discover_skips_symlinked_root_dir(tmp_path):
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "secret.jsonl").write_text('{"secret":"TOPSECRET"}\n')
    root_link = tmp_path / "rootlink"
    root_link.symlink_to(outside)
    assert discover_claude_sessions(root_link) == []
    assert discover_codex_sessions(root_link) == []
    assert resolve_opencode_db_paths(root_link) == []


def test_analyze_counts_file_aliases_once_and_identical_copies_separately(tmp_path, suspicious_fixture):
    first = tmp_path / "first.jsonl"
    first.write_bytes(suspicious_fixture.read_bytes())
    copy = tmp_path / "copy.jsonl"
    copy.write_bytes(first.read_bytes())
    alias = tmp_path / "alias.jsonl"
    alias.hardlink_to(first)
    link = tmp_path / "link.jsonl"
    link.symlink_to(first)

    expected = analyze([first, copy])
    sessions, findings, warnings = analyze([first, str(first), alias, link, copy])
    assert len(sessions) == 2
    assert findings and findings == expected[1]
    assert warnings == expected[2]


def test_supported_alias_preserves_first_slot_and_distinct_file(tmp_path):
    original = tmp_path / "session.jsonl"
    other = tmp_path / "other.jsonl"
    original.touch()
    other.touch()
    alias = tmp_path / "unknown.txt"
    alias.symlink_to(original)
    for paths in ([alias, other, alias, original], [original, other, alias]):
        assert expand_inputs(list(map(str, paths))) == [original, other]


@pytest.mark.parametrize("compressed", [False, True])
def test_codex_jsonl_alias_keeps_rollout_scannable(tmp_path, compressed):
    import zstandard

    target = tmp_path / ("rollout.jsonl.zst" if compressed else "rollout.jsonl")
    data = (
        b'{"type":"session_meta","payload":{"id":"example","cwd":"/repo"}}\n'
        b'{"type":"response_item","payload":{"type":"function_call","call_id":"c",'
        b'"name":"exec_command","arguments":{"cmd":"echo x > /outside"}}}\n'
    )
    target.write_bytes(zstandard.ZstdCompressor().compress(data) if compressed else data)
    alias = tmp_path / "a.jsonl"
    alias.hardlink_to(target)
    assert expand_inputs([str(tmp_path)]) == [alias]
    for paths in ([alias], expand_inputs([str(alias), str(target)]),
                  discover_latest(source="codex", codex_dir=tmp_path)):
        sessions, findings, warnings = analyze(paths)
        assert not warnings
        assert [s.session_id for s in sessions] == ["example"]
        assert [f.rule for f in findings] == ["WRITE_OUTSIDE_WORKSPACE"]


def test_the_journal_of_a_workflow_is_no_session(tmp_path, clean_fixture):
    """Claude Code keeps a list of the agents of a workflow next to their transcripts."""
    projects = tmp_path / "projects"
    session = projects / "-work-app" / "11111111-2222-3333-4444-555555555555"
    workflow = session / "subagents" / "workflows" / "wf_1"
    workflow.mkdir(parents=True)
    transcript = session.with_suffix(".jsonl")
    transcript.write_bytes(clean_fixture.read_bytes())
    agent = workflow / "agent-1.jsonl"
    agent.write_bytes(clean_fixture.read_bytes().replace(b"sess-clean-0002", b"sess-clean-0003"))
    journal = workflow / "journal.jsonl"
    journal.write_text('{"type":"launched","inputSha256":"0"}\n{"type":"started","agentId":"1"}\n', encoding="utf-8")

    assert set(expand_inputs([str(projects)])) == {transcript, agent}
    assert set(discover_latest(source="claude-code", claude_dir=str(projects))) == {transcript, agent}
    # Named by the user, it is read and reported as no transcript.
    assert expand_inputs([str(journal)]) == [journal]
