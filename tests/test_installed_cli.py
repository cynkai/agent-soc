"""Exercise the installed console script outside the source tree."""

import json
import os
import shutil
import sqlite3
import subprocess
import sys
import sysconfig
from contextlib import closing
from pathlib import Path

import pytest


def isolated_env(tmp_path):
    env = os.environ.copy()
    env.pop("PYTHONPATH", None)
    env["HOME"] = env["USERPROFILE"] = str(tmp_path)
    env["XDG_DATA_HOME"] = str(tmp_path / ".local/share")
    env["PYTHONIOENCODING"] = "utf-8"
    return env


@pytest.fixture
def cli(tmp_path):
    script = shutil.which("agent-soc", path=sysconfig.get_path("scripts"))
    if not script:
        pytest.skip("Console script unavailable in this interpreter's scripts directory")
    env = isolated_env(tmp_path)

    def run(*args, input=None, io_encoding="utf-8", capture_encoding="utf-8"):
        env["PYTHONIOENCODING"] = io_encoding
        return subprocess.run(
            [script, *args],
            cwd=tmp_path, env=env, input=input, capture_output=True, encoding=capture_encoding, timeout=30,
        )
    return run


@pytest.fixture
def scan(cli):
    return lambda *args: cli("scan", *args, "--format", "json")


def test_first_run_demo(tmp_path, cli):
    assert "agent-soc demo" in cli("--help").stdout
    assert "--output" in cli("demo", "--help").stdout
    before = set(tmp_path.iterdir())
    result = cli("demo")
    assert result.returncode == 0, result.stderr
    assert "Synthetic demo" in result.stdout and "demo.jsonl" in result.stdout
    assert "agent-soc sessions --source all" in result.stdout
    assert set(tmp_path.iterdir()) == before
    path = tmp_path / "PRIVATE café.html"
    saved = cli("demo", "-o", str(path))
    assert saved.returncode == 0, saved.stderr
    assert "Synthetic demo" in path.read_text(encoding="utf-8")
    path.write_bytes(b"sentinel")
    retry = cli("demo", "-o", str(path))
    # With shutil.copy2-based publication, overwriting the output succeeds.
    assert retry.returncode == 0, retry.stderr
    assert "Synthetic demo" in path.read_text(encoding="utf-8")


def test_installed_replay(tmp_path, cli):
    fixture = Path(__file__).parent / "fixtures/claude_code_suspicious.jsonl"
    shutil.copy(fixture, tmp_path / "session.jsonl")
    gate = cli("scan", "session.jsonl", "--quiet", "--fail-on", "high")
    assert gate.returncode == 2, gate.stderr
    result = cli("replay", "session.jsonl", "-o", "incident.html")
    assert result.returncode == 0, result.stderr
    page = (tmp_path / "incident.html").read_text(encoding="utf-8")
    assert "Command · cat" in page and "default-src 'none'" in page
    for text in (page, result.stdout, result.stderr):
        assert "sess-suspicious-0001" not in text and "sk-proj-AbCdEf" not in text


def test_private_diagnostics(tmp_path, scan):
    path = tmp_path / "PRIVATE café.jsonl"
    for data in (None, b"", b"SECRET"):
        if data is not None:
            path.write_bytes(data)
        result = scan(str(path))
        assert result.returncode == 1
        assert not result.stdout and "Check" in result.stderr
        assert "PRIVATE" not in result.stderr and "SECRET" not in result.stderr


def test_summary_allowlist(tmp_path, cli):
    sentinel = "SENTINEL_PRIVATE"
    path = tmp_path / f"{sentinel}.jsonl"
    broken = tmp_path / "empty.jsonl"
    broken.touch()
    path.write_text(json.dumps({
        "timestamp": "2024-09-30T12:34:56Z", "type": "session_meta",
        "payload": {"id": sentinel, "cwd": "/" + sentinel},
    }) + "\n" + json.dumps({
        "type": "response_item", "payload": {
            "type": "function_call", "name": "exec_command", "call_id": sentinel,
            "arguments": json.dumps({"cmd": "echo hi > /outside/" + sentinel}),
        },
    }) + "\n" + sentinel, encoding="utf-8")

    def check(code, *args):
        result = cli("scan", "--summary", *args)
        assert result.returncode == code
        assert result.stderr == "" and sentinel not in result.stdout
        data = json.loads(result.stdout)
        assert set(data) == {"sessions", "sessions_without_tool_calls", "tool_calls",
                             "findings", "by_severity", "skipped_files", "partial_records",
                             "incomplete"}
        assert set(data["by_severity"]) == {"critical", "high", "medium", "low", "info"}
        assert all(type(n) is int for n in data["by_severity"].values())
        assert all(type(v) in (int, bool) for k, v in data.items() if k != "by_severity")
        return data

    assert check(1, str(broken))["incomplete"]
    assert check(1, "--latest", "--source", "all")["incomplete"]
    metadata = tmp_path / "metadata.jsonl"
    metadata.write_text('{"type":"session_meta","payload":{"id":"SENTINEL_PRIVATE"}}')
    empty = check(0, str(metadata))
    assert check(1, "--strict-coverage", str(metadata)) == empty
    assert empty["incomplete"] and empty["sessions_without_tool_calls"] == 1
    assert check(1, "--config", sentinel, str(path))["incomplete"]
    assert check(1, "--source", sentinel)["incomplete"]
    assert check(1, "--json", sentinel, str(path))["incomplete"]
    assert not (tmp_path / sentinel).exists()
    partial = check(0, str(path))
    assert partial["partial_records"]
    assert check(1, "--strict-coverage", str(path)) == partial
    assert check(2, "--strict-coverage", "--fail-on", "info", str(path)) == partial
    assert cli("scan", "--strict-coverage", "--quiet", str(path)).returncode == 1
    mixed = check(1, str(path), str(broken))
    assert mixed["incomplete"] and mixed["skipped_files"] == 1
    assert mixed["tool_calls"] == 1 and mixed["findings"] > 0
    assert check(2, str(path), str(broken), "--fail-on", "info") == mixed
    clean = check(0, str(Path(__file__).parent / "fixtures/claude_code_clean.jsonl"))
    assert not clean["incomplete"] and clean["sessions"] == 1
    fixture = Path(__file__).parent / "fixtures/claude_code_clean.jsonl"
    assert check(0, "--strict-coverage", "--no-config", "--fail-on", "high", str(fixture)) == clean
    assert check(1, "--strict-coverage", str(fixture), str(metadata))["sessions"] == 2
    report = cli("scan", "--format", "json", "--strict-coverage", str(metadata))
    assert report.returncode == 1 and json.loads(report.stdout)["warnings"]


@pytest.mark.parametrize("source,flag", [
    ("claude-code", "--claude-dir"), ("codex", "--codex-dir"), ("opencode", "--opencode-db")
])
def test_installed_first_scan(tmp_path, scan, source, flag):
    root = tmp_path / "audit # café"
    root.mkdir()
    if source == "claude-code":
        shutil.copy(Path(__file__).parent / "fixtures/claude_code_clean.jsonl", root / "record.jsonl")
    elif source == "codex":
        (root / "rollout.jsonl").write_text(
            '{"type":"session_meta","payload":{"id":"sample","cwd":"/repo"}}\n',
            encoding="utf-8",
        )
    else:
        with closing(sqlite3.connect(root / "sample.sqlite")) as db:
            db.executescript("""
                CREATE TABLE session(id, directory);
                INSERT INTO session VALUES ('sample', '/repo');
                CREATE TABLE part(session_id, time_created, data);
            """)

    result = scan("--latest", "--source", source, flag, str(root))
    assert result.returncode == 0, result.stderr
    assert [s["source"] for s in json.loads(result.stdout)["sessions"]] == [source]
    if source != "claude-code":
        assert "no recognized tool calls" in result.stderr


def test_installed_config_audit(tmp_path, cli):
    sentinel = "PRIVATE café"
    payload = json.dumps({"mcpServers": {sentinel: {
        "command": sentinel,
        "args": ["--token", sentinel, "https://example.invalid/" + sentinel],
        "env": {"API_KEY": sentinel},
        "autoApprove": ["*"],
    }}}, ensure_ascii=False).encode("utf-8")

    def run(kind, data):
        return subprocess.run(
            [sys.executable, "-I", "-m", "agent_soc.config_audit", kind],
            input=data, cwd=tmp_path, env=isolated_env(tmp_path),
            capture_output=True, timeout=30,
        )

    result = run("mcp", payload)
    assert result.returncode == 0 and not result.stderr
    assert result.stdout.isascii() and sentinel.encode() not in result.stdout
    assert json.loads(result.stdout) == {"servers": 1, "findings": [{
        "server": 1, "flags": ["broad-tools", "credential-argument",
                               "credential-binding", "http-reference"]}]}

    skill = run("skill", b"---\r\nallowed-tools: Bash(*)\r\n---\r\n"
                        b"API_KEY=PRIVATE https://example.invalid")
    assert skill.returncode == 0 and not skill.stderr
    assert b"PRIVATE" not in skill.stdout
    assert json.loads(skill.stdout) == {
        "flags": ["broad-tools", "credential-mention", "http-reference"]}

    bad = run("mcp", b'{"mcpServers": "' + sentinel.encode())
    assert bad.returncode == 2 and not bad.stderr
    assert json.loads(bad.stdout) == {"error": "invalid input"}
    assert sentinel.encode() not in bad.stdout

    installed = cli("config-audit", "mcp", input=payload.decode("utf-8"))
    assert installed.returncode == 0 and not installed.stderr
    assert installed.stdout.isascii() and sentinel not in installed.stdout
    assert json.loads(installed.stdout) == {"servers": 1, "findings": [{
        "server": 1, "flags": ["broad-tools", "credential-argument",
                               "credential-binding", "http-reference"]}]}

    example = cli("config-audit", "mcp", "--example")
    assert example.returncode == 0 and not example.stderr
    assert json.loads(example.stdout) == {"servers": 3, "findings": [
        {"server": 2, "flags": ["broad-tools", "credential-binding", "endpoint"]},
        {"server": 3, "flags": ["credential-argument", "http-reference"]},
    ]}
    skill_example = cli("config-audit", "skill", "--example")
    assert skill_example.returncode == 0 and not skill_example.stderr
    assert json.loads(skill_example.stdout) == {
        "flags": ["broad-tools", "credential-mention", "http-reference"]}


def test_home_discovery(tmp_path, cli, scan):
    args = ("--source", "all")
    assert scan("--latest", *args).returncode == 1
    claude = tmp_path / ".claude/projects/project/session.jsonl"
    codex = tmp_path / ".codex/sessions/day/rollout.jsonl"
    database = tmp_path / ".local/share/opencode/opencode.db"
    for path in (claude, codex, database):
        path.parent.mkdir(parents=True)
    shutil.copy(Path(__file__).parent / "fixtures/claude_code_clean.jsonl", claude)
    codex.write_text(json.dumps({"type": "response_item", "payload": {
        "type": "function_call", "name": "exec_command", "arguments": '{"cmd":"git status"}'
    }}), encoding="utf-8")
    with closing(sqlite3.connect(database)) as db:
        db.executescript("""
            CREATE TABLE session(id, directory);
            INSERT INTO session VALUES ('sample', '/repo');
            CREATE TABLE part(session_id, time_created, data);
            INSERT INTO part VALUES ('sample', 1, '{"type":"tool","tool":"bash","state":{"input":{"command":"git status"}}}');
        """)
    for i, path in enumerate((claude, codex, database)):
        os.utime(path, (1700000000 + i, 1700000000 + i))
    listing = cli("sessions", *args, "--json")
    assert len(json.loads(listing.stdout)["sessions"]) == 3
    result = scan("--latest", "3", *args)
    assert result.returncode == 0 and not result.stderr
    sessions = json.loads(result.stdout)["sessions"]
    assert [s["source"] for s in sessions] == ["opencode", "codex", "claude-code"]
    assert all(s["tool_calls"] for s in sessions)

    database.unlink()
    broken = codex.with_name("PRIVATE.jsonl")
    broken.write_bytes(b"SECRET")
    assert scan("--latest", *args).returncode == 1
    mixed = scan("--latest", "3", *args)
    assert mixed.returncode == 1
    assert "Incomplete audit" in mixed.stderr
    assert len(json.loads(mixed.stdout)["sessions"]) == 2
    for secret in ("PRIVATE", "SECRET"):
        assert secret not in mixed.stdout + mixed.stderr
    broken.unlink()
    with codex.open("ab") as stream:
        stream.write(b"\nSECRET\n")
    partial = scan("--latest", *args)
    assert "Incomplete audit" in partial.stderr
    assert "SECRET" not in partial.stdout + partial.stderr


def test_version_help_completion(tmp_path, cli):
    import agent_soc

    version = cli("--version")
    assert version.returncode == 0, version.stderr
    assert version.stdout.strip() == f"agent-soc {agent_soc.__version__}"

    help_out = cli("--help")
    assert help_out.returncode == 0, help_out.stderr
    assert "Local-first security audit" in help_out.stdout

    module = subprocess.run(
        [sys.executable, "-m", "agent_soc", "--version"],
        cwd=tmp_path, env=isolated_env(tmp_path),
        capture_output=True, text=True, timeout=30,
    )
    assert module.returncode == 0, module.stderr
    assert module.stdout.strip() == f"agent-soc {agent_soc.__version__}"

    for shell in ("bash", "zsh", "fish"):
        result = cli("completion", shell)
        assert result.returncode == 0, result.stderr
        assert "agent-soc" in result.stdout


@pytest.mark.parametrize("encoding", ["ascii", "cp1252:replace"])
def test_json_pipes(tmp_path, cli, encoding):
    label = "café-서울-🚀"
    path = tmp_path / ".claude/projects/project" / f"{label}.jsonl"
    path.parent.mkdir(parents=True)
    secret = "SyntheticOnly42"
    record = {
        "type": "assistant", "sessionId": label,
        "message": {"role": "assistant", "content": [{
            "type": "tool_use", "id": "tu-01", "name": "Write",
            "input": {"file_path": "config.json", "content": json.dumps({"password": secret})},
        }]},
    }
    path.write_text(json.dumps(record, ensure_ascii=False) + "\n{broken\n", encoding="utf-8")
    saved = tmp_path / "report.json"
    result = cli("scan", path, "--format", "json", "--json", saved,
                 "--strict-coverage", "--fail-on", "info", io_encoding=encoding)
    assert result.returncode == 2, result.stderr
    report = json.loads(result.stdout)
    assert report == json.loads(saved.read_text(encoding="utf-8"))
    assert report["sessions"][0]["session_id"] == label
    assert report["coverage"]["partial_records"] and report["findings"]
    assert "Incomplete audit" in result.stderr
    assert secret not in json.dumps(report) + result.stderr

    request = json.dumps({"jsonrpc": "2.0", "id": label, "method": "tools/list"})
    for args, payload in [
        (("mcp",), request + "\n"), (("rules", "--json"), None),
        (("sessions", "--json"), None), (("config-audit", "mcp", "--example"), None),
        (("config-audit", "skill", "--example"), None), (("scan", path, "--summary"), None),
    ]:
        result = cli(*args, input=payload, io_encoding=encoding)
        assert result.returncode == 0 and not result.stderr
        data = json.loads(result.stdout)
        assert secret not in json.dumps(data)
        if args[0] == "mcp":
            assert data["id"] == label
        if args[0] == "sessions":
            assert label in data["sessions"][0]["transcript"]


@pytest.mark.parametrize("suffix", ["", "-서울"])
def test_markdown_cp932_preserves_distinct_session_labels(tmp_path, cli, suffix):
    label = "東京〜大阪～" + suffix
    path = tmp_path / "synthetic.jsonl"
    path.write_text(json.dumps({
        "type": "assistant", "sessionId": label,
        "message": {"role": "assistant", "content": "SyntheticOnly42"},
    }) + "\n", encoding="utf-8")
    saved = tmp_path / "report.md"
    result = cli("scan", path, "--no-config", "--md", saved,
                 io_encoding="cp932", capture_encoding="cp932")
    assert result.returncode == 0, result.stderr
    stdout = result.stdout
    report = saved.read_text(encoding="utf-8")
    assert label in report
    assert r"東京\u301c大阪～" + ascii(suffix)[1:-1] in stdout
    assert "SyntheticOnly42" not in stdout + report
