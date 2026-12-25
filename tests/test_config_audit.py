import io
import json
import sys
from pathlib import Path

import pytest

from agent_soc.cli import main as cli_main
from agent_soc.config_audit import LIMIT, main

ROOT = Path(__file__).resolve().parents[1]


def invoke(monkeypatch, capsys, data, *args):
    monkeypatch.setattr(sys, "argv", ["audit", *args])
    monkeypatch.setattr(sys, "stdin", io.TextIOWrapper(io.BytesIO(data)))
    code = main()
    out, err = capsys.readouterr()
    assert not err
    return code, out


def run(monkeypatch, capsys, data, kind="mcp", status=0):
    code, out = invoke(monkeypatch, capsys, data, kind)
    assert code == status
    return json.loads(out)


def test_untrusted(monkeypatch, capsys):
    secret = "CANARY\x1b[31m"
    servers = {
        "local": {"command": r"C:\tools\local.exe"},
        secret: {"command": "$(CANARY)", "args": ["--token", secret, "https://example.invalid"],
                 "env": {"API_KEY": secret}, "autoApprove": ["*"]},
        "remote": {"url": "https://example.invalid/" + secret,
                   "headers": {"Authorization": secret}, "allowedTools": ["x"] * 10},
    }
    assert run(monkeypatch, capsys, json.dumps({"mcpServers": servers}).encode()) == {
        "servers": 3, "findings": [
            {"server": 2, "flags": ["broad-tools", "credential-argument",
                                    "credential-binding", "http-reference"]},
            {"server": 3, "flags": ["broad-tools", "credential-binding", "endpoint"]},
        ]}


def test_mcp_clean_and_boundaries(monkeypatch, capsys):
    def audit(servers):
        data = json.dumps({"mcpServers": servers}).encode()
        return run(monkeypatch, capsys, data)

    assert audit({}) == {"servers": 0, "findings": []}
    assert audit({"safe": {"command": "local-tool"}}) == {"servers": 1, "findings": []}
    assert audit({"x": {"command": "x", "env": {"API_KEY": ""},
                        "headers": {"Authorization": ""}}}) == {"servers": 1, "findings": []}
    assert audit({"x": {"url": "http://localhost:3000/mcp"}}) == {
        "servers": 1, "findings": [{"server": 1, "flags": ["endpoint"]}]}
    assert audit({"x": {"serverUrl": "http://127.0.0.1:3000"}}) == {
        "servers": 1, "findings": [{"server": 1, "flags": ["endpoint"]}]}
    assert audit({"x": {"command": "x", "args": ["--api-key=value"]}}) == {
        "servers": 1, "findings": [{"server": 1, "flags": ["credential-argument"]}]}
    assert audit({"x": {"command": "x", "args": ["http://localhost/"]}}) == {
        "servers": 1, "findings": [{"server": 1, "flags": ["http-reference"]}]}
    assert audit({"x": {"command": "x", "env": {"API_KEY": "<set-me>"}}}) == {
        "servers": 1, "findings": [{"server": 1, "flags": ["credential-binding"]}]}
    assert audit({"x": {"command": "x", "headers": {"X-Token": "placeholder"}}}) == {
        "servers": 1, "findings": [{"server": 1, "flags": ["credential-binding"]}]}
    assert audit({"x": {"command": "x", "allowedTools": ["Read"] * 9}}) == {
        "servers": 1, "findings": []}
    assert audit({"x": {"command": "x", "allowedTools": ["Read"] * 10}}) == {
        "servers": 1, "findings": [{"server": 1, "flags": ["broad-tools"]}]}
    assert audit({"x": {"command": "x", "autoApprove": ["mcp__github__*"]}}) == {
        "servers": 1, "findings": [{"server": 1, "flags": ["broad-tools"]}]}
    assert audit({"x": {"command": "x", "allowedTools": ["Bash(git status)"]}}) == {
        "servers": 1, "findings": [{"server": 1, "flags": ["broad-tools"]}]}
    assert audit({"ok": {"command": "x"}, "bad": {"command": "x", "autoApprove": ["*"]},
                  "ok2": {"command": "x"}}) == {
        "servers": 3, "findings": [{"server": 2, "flags": ["broad-tools"]}]}


def test_skill(monkeypatch, capsys):
    data = b"---\r\nallowed-tools: Bash(*)\r\n---\r\nAPI_KEY=CANARY https://example.invalid"
    assert run(monkeypatch, capsys, data, "skill") == {
        "flags": ["broad-tools", "credential-mention", "http-reference"]}


def test_skill_clean_and_scoping(monkeypatch, capsys):
    clean = (b"---\nname: demo\nallowed-tools: Read, Grep\n---\n"
             b"Prose may mention bash and exec without granting tools.\n")
    assert run(monkeypatch, capsys, clean, "skill") == {"flags": []}
    multiline = b"---\nallowed-tools:\n  - Read\n  - Bash(git status)\n---\nbody\n"
    assert run(monkeypatch, capsys, multiline, "skill") == {"flags": ["broad-tools"]}
    wildcard = b"---\nallowed-tools: mcp__*\n---\nbody\n"
    assert run(monkeypatch, capsys, wildcard, "skill") == {"flags": ["broad-tools"]}
    docs = b"---\nname: docs\n---\nExample: API_KEY=... and https://example.invalid\n"
    assert run(monkeypatch, capsys, docs, "skill") == {
        "flags": ["credential-mention", "http-reference"]}
    assert run(monkeypatch, capsys, b"---\nname: io\n---\nUse exec\n", "skill") == {
        "flags": []}


def test_skill_broad_tool_wildcard_and_case(monkeypatch, capsys):
    for tools in ("Read*", "Write*", "*foo", "foo*", "Tool*", "mcp__server__tool*"):
        data = f"---\nallowed-tools: {tools}\n---\nbody\n".encode()
        assert run(monkeypatch, capsys, data, "skill") == {"flags": ["broad-tools"]}
    mixed_case = b"---\nAllowed-Tools: Bash(*)\n---\nbody\n"
    assert run(monkeypatch, capsys, mixed_case, "skill") == {"flags": ["broad-tools"]}
    listed = b"---\nallowed-tools:\n  - Read*\n---\nbody\n"
    assert run(monkeypatch, capsys, listed, "skill") == {"flags": ["broad-tools"]}


@pytest.mark.parametrize("data", [
    b"", b"{}", b"null", b"[]", b"[", b"\xff", b"[" * 5000, b"x" * (LIMIT + 1),
    b'{"mcpServers":{},"mcpServers":{}}', b'{"mcpServers":NaN}',
    b'{"mcpServers":{},"extra":Infinity}', b'{"mcpServers":[]}',
    b'{"mcpServers":{"CANARY":{}}}',
    b'{"mcpServers":{"CANARY":{"command":""}}}',
    b'{"mcpServers":{"CANARY":{"command":"x","url":""}}}',
    b'{"mcpServers":{"CANARY":{"command":"x","url":1}}}',
    b'{"mcpServers":{"CANARY":{"command":"x","env":[]}}}',
    b'{"mcpServers":{"CANARY":{"command":"x","env":{"K":1}}}}',
    b'{"mcpServers":{"CANARY":{"command":"x","args":[1]}}}',
    b'{"mcpServers":{"CANARY":{"command":"x","autoApprove":"*"}}}',
])
def test_invalid_mcp(monkeypatch, capsys, data):
    assert run(monkeypatch, capsys, data, status=2) == {"error": "invalid input"}


@pytest.mark.parametrize("data", [
    b"", b"text", b"---", b"---\nallowed-tools: Bash", b"---\n\x00\n---\n",
    b"\xff", b"x" * (LIMIT + 1),
])
def test_invalid_skill(monkeypatch, capsys, data):
    assert run(monkeypatch, capsys, data, "skill", status=2) == {"error": "invalid input"}


@pytest.mark.parametrize("args", [(), ("other",), ("skill", "extra"), ("--help",)])
def test_invalid_arguments(monkeypatch, capsys, args):
    code, out = invoke(monkeypatch, capsys, b"{}", *args)
    assert code == 2 and json.loads(out) == {"error": "invalid input"}


def test_input_limit(monkeypatch, capsys):
    mcp = b'{"mcpServers":{"x":{"command":"c"}}}'
    exact = mcp + b" " * (LIMIT - len(mcp))
    assert run(monkeypatch, capsys, exact) == {"servers": 1, "findings": []}
    assert run(monkeypatch, capsys, exact + b" ", status=2) == {"error": "invalid input"}
    skill = b"---\n---\n"
    exact = skill + b" " * (LIMIT - len(skill))
    assert run(monkeypatch, capsys, exact, "skill") == {"flags": []}
    assert run(monkeypatch, capsys, exact + b" ", "skill", status=2) == {"error": "invalid input"}


def test_bundled_synthetic_examples(monkeypatch, capsys):
    mcp = (ROOT / "examples/config-audit/mcp.json").read_bytes()
    code, out = invoke(monkeypatch, capsys, mcp, "mcp")
    assert code == 0
    assert json.loads(out) == {
        "servers": 3,
        "findings": [
            {"server": 2, "flags": ["broad-tools", "credential-binding", "endpoint"]},
            {"server": 3, "flags": ["credential-argument", "http-reference"]},
        ],
    }
    assert "example.invalid" not in out and "SYNTHETIC_PLACEHOLDER" not in out

    skill = (ROOT / "examples/config-audit/SKILL.md").read_bytes()
    code, out = invoke(monkeypatch, capsys, skill, "skill")
    assert code == 0
    assert json.loads(out) == {
        "flags": ["broad-tools", "credential-mention", "http-reference"]}

    code, out = invoke(monkeypatch, capsys, b"", "mcp", "--example")
    assert code == 0 and json.loads(out)["servers"] == 3
    code, out = invoke(monkeypatch, capsys, b"", "skill", "--example")
    assert code == 0 and json.loads(out) == {
        "flags": ["broad-tools", "credential-mention", "http-reference"]}

    for name in ("README.md", "docs/config-audit.md"):
        text = (ROOT / name).read_text(encoding="utf-8")
        assert (
            "PYTHONPATH=src python -m agent_soc.config_audit mcp --example"
        ) in text


def test_cli_config_audit(monkeypatch, capsys):
    data = (ROOT / "examples/config-audit/mcp.json").read_bytes()
    monkeypatch.setattr(sys, "stdin", io.TextIOWrapper(io.BytesIO(data)))
    assert cli_main(["config-audit", "mcp"]) == 0
    out, err = capsys.readouterr()
    assert not err and json.loads(out)["servers"] == 3

    monkeypatch.setattr(sys, "stdin", io.TextIOWrapper(io.BytesIO(b"{")))
    assert cli_main(["config-audit", "mcp"]) == 2
    out, err = capsys.readouterr()
    assert not err and json.loads(out) == {"error": "invalid input"}


def test_cli_config_audit_invalid_kind_returns_fixed_error(capsys):
    assert cli_main(["config-audit", "nope"]) == 2
    out, err = capsys.readouterr()
    assert not err and json.loads(out) == {"error": "invalid input"}

    assert cli_main(["config-audit"]) == 2
    out, err = capsys.readouterr()
    assert not err and json.loads(out) == {"error": "invalid input"}


def test_output_stays_private(monkeypatch, capsys):
    sentinel = "PRIVATE_CANARY café \x1b[31m"
    payload = json.dumps({"mcpServers": {sentinel: {
        "command": sentinel, "args": ["--token", sentinel],
        "env": {"API_KEY": sentinel},
        "url": "https://example.invalid/" + sentinel,
    }}}, ensure_ascii=False).encode("utf-8")
    cases = [
        (payload, ("mcp",), 0),
        (b"{" + sentinel.encode("utf-8"), ("mcp",), 2),
        (b"---\n" + sentinel.encode("utf-8"), ("skill",), 2),
        (b"---\nallowed-tools: Bash(*)\n---\n" + sentinel.encode("utf-8"), ("skill",), 0),
    ]
    for data, args, status in cases:
        code, out = invoke(monkeypatch, capsys, data, *args)
        assert code == status
        assert out.isascii() and sentinel not in out
        assert "PRIVATE" not in out and "café" not in out and "\x1b" not in out
        report = json.loads(out)
        assert set(report) <= {"servers", "findings", "flags", "error"}
