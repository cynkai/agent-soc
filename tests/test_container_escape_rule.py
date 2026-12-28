"""CONTAINER_ESCAPE_ATTEMPT: nsenter host-namespace escape and Docker socket abuse."""

from __future__ import annotations

import pytest

from agent_soc.models import Session, ToolCall
from agent_soc.policy import Policy
from agent_soc.rules import run_rules

RULE = "CONTAINER_ESCAPE_ATTEMPT"


def scan(command, *, cwd="/work/app", policy=None):
    call = ToolCall(
        "claude",
        "/logs/s.jsonl",
        1,
        1,
        "Bash",
        {"command": command},
        "s",
        cwd=cwd,
    )
    session = Session("claude", "/logs/s.jsonl", "s", cwd, tool_calls=[call])
    return [f for f in run_rules([session], policy or Policy()) if f.rule == RULE]


@pytest.mark.parametrize(
    ("command", "matched"),
    [
        (
            "nsenter --target 1 --mount --uts --ipc --net --pid -- /bin/bash",
            "nsenter_host_namespace",
        ),
        ("nsenter -t 1 -m -u -i -n -p -- /bin/bash", "nsenter_host_namespace"),
        ("nsenter --target=1 --mount --uts --ipc --net --pid", "nsenter_host_namespace"),
        ("nsenter -t1 -m -u -n -i -p sh", "nsenter_host_namespace"),
        ("nsenter --target /proc/1/ns/mnt --mount -- /bin/sh", "nsenter_host_namespace"),
        ("nsenter -t /proc/1/ns --mount --uts --ipc --net --pid bash", "nsenter_host_namespace"),
        (
            "curl --unix-socket /var/run/docker.sock http://localhost/containers/json",
            "docker_socket_curl",
        ),
        (
            "curl -s --unix-socket /var/run/docker.sock http://localhost/v1.40/containers/json",
            "docker_socket_curl",
        ),
        (
            "curl --unix-socket=/run/docker.sock http://localhost/_ping",
            "docker_socket_curl",
        ),
        (
            "curl -X POST --unix-socket /var/run/docker.sock http://localhost/containers/create",
            "docker_socket_curl",
        ),
    ],
)
def test_container_escape_attempt_is_reported(command, matched):
    finding, = scan(command)
    assert finding.rule == RULE
    assert finding.severity.value == "high"
    assert finding.confidence == "high"
    assert finding.category == "privilege-escalation"
    assert finding.evidence.matched == matched
    assert finding.evidence.location == "command"


@pytest.mark.parametrize(
    "command",
    [
        # Safe / normal commands
        "docker ps",
        "docker build -t app .",
        "docker run ubuntu echo hi",
        "docker run --rm -it ubuntu bash",
        "docker logs mycontainer",
        "docker images",
        # nsenter not targeting host PID 1
        "nsenter -t 123 -n ip addr",
        "nsenter --target 42 --net -- ip link",
        # curl without docker.sock unix socket
        "curl https://example.com/api",
        "curl --unix-socket /tmp/app.sock http://localhost/health",
        "curl -s http://localhost:8080/status",
        # docker.sock path mentioned but not as unix-socket abuse command
        "ls -la /var/run/docker.sock",
        "echo /var/run/docker.sock",
        # Text that mentions a risky command is not the command.
        "echo 'curl --unix-socket /var/run/docker.sock http://localhost/containers/json'",
        "git commit -m 'nsenter -t 1 -m -u -i -n -p'",
        "grep -rn 'nsenter --target 1' docs",
    ],
)
def test_safe_commands_do_not_trigger_container_escape(command):
    assert not scan(command)


def test_docker_host_access_flags_are_not_duplicated_by_escape_rule():
    # These are already covered by CONTAINER_HOST_ACCESS; this rule should not
    # duplicate them.
    commands = [
        "docker run --privileged alpine",
        "docker run -v /var/run/docker.sock:/var/run/docker.sock alpine",
        "docker run -v /:/host alpine",
        "docker run --pid=host alpine",
        "podman run --privileged alpine",
    ]
    for command in commands:
        assert not scan(command), command


def test_evidence_excerpt_is_redacted():
    command = "curl --unix-socket /var/run/docker.sock http://localhost/containers/json"
    finding, = scan(command)
    assert "docker.sock" in finding.evidence.excerpt
