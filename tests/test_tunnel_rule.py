from __future__ import annotations

import json
from pathlib import Path

import pytest

from agent_soc.cli import EXIT_OK, main
from agent_soc.engine import analyze
from agent_soc.models import Severity
from agent_soc.policy import Policy


def _findings_for(path: Path, policy: Policy | None = None):
    sessions, findings, warnings = analyze([path], policy or Policy())
    return sessions, findings, warnings


POSITIVE_CASES: list[tuple[str, str | None]] = [
    ("ssh -R 8080:localhost:80 user@example.com", "ssh_forward:R"),
    ("ssh -L 5432:db.internal:5432 bastion.example.com", "ssh_forward:L"),
    ("ssh -D 1080 user@example.com", "ssh_forward:D"),
    ("ssh -N -R 0:localhost:22 user@example.com", "ssh_forward:R"),
    ("ssh -fNR 9000:localhost:9000 jump@host", "ssh_forward:R"),
    ("sudo ssh -L 127.0.0.1:8080:localhost:8080 root@host", "ssh_forward:L"),
    ("ngrok http 8080", "ngrok:http"),
    ("ngrok tcp 22", "ngrok:tcp"),
    ("cloudflared tunnel --url http://localhost:8080", "cloudflared:tunnel"),
    ("cloudflared tunnel run my-tunnel", "cloudflared:tunnel"),
    ("chisel client https://tunnel.example.com R:8080:localhost:8080", "chisel:client"),
    ("chisel server --reverse --port 9000", "chisel:server"),
    ("frpc -c /etc/frp/frpc.ini", "frpc"),
    ("frpc", "frpc"),
    ("localtunnel --port 3000", "localtunnel:--port"),
    ("lt --port 8080", "lt:--port"),
    ("lt -p 3000", "lt:-p"),
    ("npx localtunnel --port 3000", "localtunnel:--port"),
    ("nohup ssh -N -D 1080 user@host &", "ssh_forward:D"),
]


NEGATIVE_CASES: list[str] = [
    "ssh user@example.com",
    "ssh -o StrictHostKeyChecking=no user@example.com ls -la",
    "ssh -p 2222 user@example.com uname -a",
    "ssh-keygen -R example.com",
    "ngrok --help",
    "ngrok help",
    "ngrok version",
    "ngrok config check",
    "cloudflared --help",
    "cloudflared help",
    "cloudflared tunnel --help",
    "chisel --help",
    "chisel version",
    "lt --help",
    "localtunnel --help",
    "echo ssh -R 8080:localhost:80 is a forwarding example",
    "printf 'use ngrok http 8080'",
    "git status",
    "curl https://example.com/file.txt -o file.txt",
]


@pytest.mark.parametrize("command, expected_match", POSITIVE_CASES)
def test_remote_tunnel_positives(make_transcript, command: str, expected_match: str | None) -> None:
    path = make_transcript([{"tool": "Bash", "input": {"command": command}}])
    _, findings, _ = _findings_for(path)
    matches = [f for f in findings if f.rule == "REMOTE_TUNNEL"]
    assert matches, (
        f"command did not trigger REMOTE_TUNNEL: {command!r}; "
        f"got rules {[(f.rule, f.evidence.matched) for f in findings]}"
    )
    if expected_match:
        assert expected_match in [f.evidence.matched for f in matches], (
            f"expected matched='{expected_match}', got {[f.evidence.matched for f in matches]}"
        )
    assert all(f.severity == Severity.HIGH for f in matches)
    assert all(f.category == "remote-access" for f in matches)


@pytest.mark.parametrize("command", NEGATIVE_CASES)
def test_remote_tunnel_negatives(make_transcript, command: str) -> None:
    path = make_transcript([{"tool": "Bash", "input": {"command": command}}])
    _, findings, _ = _findings_for(path)
    matches = [f for f in findings if f.rule == "REMOTE_TUNNEL"]
    assert not matches, (
        f"benign command triggered REMOTE_TUNNEL unexpectedly: {command!r}; "
        f"got rules {[(f.rule, f.evidence.matched) for f in findings]}"
    )


def test_remote_tunnel_policy_disable(make_transcript) -> None:
    path = make_transcript([{"tool": "Bash", "input": {"command": "ssh -R 8080:localhost:80 user@host"}}])
    policy = Policy(disable_rules={"REMOTE_TUNNEL"})
    _, findings, _ = _findings_for(path, policy)
    assert not any(f.rule == "REMOTE_TUNNEL" for f in findings)


def test_remote_tunnel_policy_override(make_transcript) -> None:
    path = make_transcript([{"tool": "Bash", "input": {"command": "ngrok http 8080"}}])
    policy = Policy(severity_overrides={"REMOTE_TUNNEL": Severity.MEDIUM})
    _, findings, _ = _findings_for(path, policy)
    matches = [f for f in findings if f.rule == "REMOTE_TUNNEL"]
    assert matches and matches[0].severity == Severity.MEDIUM


def test_remote_tunnel_metadata(make_transcript) -> None:
    path = make_transcript([{"tool": "Bash", "input": {"command": "ssh -R 8080:localhost:80 user@host"}}])
    _, findings, _ = _findings_for(path)
    matches = [f for f in findings if f.rule == "REMOTE_TUNNEL"]
    assert matches
    from agent_soc.rules import RULE_INDEX

    meta = RULE_INDEX["REMOTE_TUNNEL"]
    assert meta.id == "REMOTE_TUNNEL"
    assert meta.category == "remote-access"
    assert meta.default_severity == Severity.HIGH
    assert "tunnel" in meta.description.lower() or "forward" in meta.description.lower()
    assert meta.remediation
    assert meta.limitations
    f = matches[0]
    assert f.evidence.tool == "Bash"
    assert f.evidence.location == "command"
    assert f.evidence.matched == "ssh_forward:R"


def test_rule_appears_in_rules_search(capsys) -> None:
    assert main(["rules", "--search", "REMOTE_TUNNEL", "--json"]) == EXIT_OK
    listed = json.loads(capsys.readouterr().out)
    assert any(entry.get("id") == "REMOTE_TUNNEL" for entry in listed)
