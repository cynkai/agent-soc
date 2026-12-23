import io
import json
import sys

import pytest

from agent_soc.config_audit import LIMIT, main


def run(monkeypatch, capsys, data, kind="mcp", status=0):
    monkeypatch.setattr(sys, "argv", ["audit", kind])
    monkeypatch.setattr(sys, "stdin", io.TextIOWrapper(io.BytesIO(data)))
    assert main() == status
    out, err = capsys.readouterr()
    assert not err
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


def test_skill(monkeypatch, capsys):
    data = b"---\r\nallowed-tools: Bash(*)\r\n---\r\nAPI_KEY=CANARY https://example.invalid"
    assert run(monkeypatch, capsys, data, "skill") == {
        "flags": ["broad-tools", "credential-mention", "http-reference"]}


@pytest.mark.parametrize("data", [
    b"", b"{}", b"[", b"\xff", b"[" * 5000, b"x" * (LIMIT + 1),
    b'{"mcpServers":{},"mcpServers":{}}', b'{"mcpServers":NaN}',
    b'{"mcpServers":{"CANARY":{"command":"x","env":[]}}}',
])
def test_invalid(monkeypatch, capsys, data):
    assert run(monkeypatch, capsys, data, status=2) == {"error": "invalid input"}
