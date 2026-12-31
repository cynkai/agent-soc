import io
import json
import sys

from agent_soc.config_audit import main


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


def test_cleartext_remote_endpoint_flagged(monkeypatch, capsys):
    data = json.dumps({"mcpServers": {"remote": {"url": "http://api.example.com/mcp"}}}).encode()
    report = run(monkeypatch, capsys, data)
    assert report["servers"] == 1
    assert report["findings"] == [{
        "server": 1,
        "flags": ["endpoint", "insecure-endpoint"],
        "details": [{
            "code": "insecure-endpoint",
            "reason": "cleartext HTTP endpoint outside loopback",
            "location": "url",
            "excerpt": "http://api.example.com/mcp",
        }],
    }]


def test_loopback_http_endpoints_not_flagged_as_insecure(monkeypatch, capsys):
    for url in (
        "http://localhost:3000/mcp",
        "http://127.0.0.1:3000",
        "http://[::1]:8080/mcp",
    ):
        data = json.dumps({"mcpServers": {"x": {"url": url}}}).encode()
        assert run(monkeypatch, capsys, data) == {
            "servers": 1, "findings": [{"server": 1, "flags": ["endpoint"]}]
        }


def test_https_remote_endpoint_not_flagged_as_insecure(monkeypatch, capsys):
    data = json.dumps({"mcpServers": {"x": {"url": "https://api.example.com/mcp"}}}).encode()
    assert run(monkeypatch, capsys, data) == {
        "servers": 1, "findings": [{"server": 1, "flags": ["endpoint"]}]
    }


def test_public_bind_url_endpoint_flagged(monkeypatch, capsys):
    data = json.dumps({"mcpServers": {"x": {"url": "http://0.0.0.0:8080/mcp"}}}).encode()
    report = run(monkeypatch, capsys, data)
    finding = report["findings"][0]
    assert finding["server"] == 1
    assert finding["flags"] == ["endpoint", "insecure-endpoint", "public-bind"]
    codes = [d["code"] for d in finding["details"]]
    assert "insecure-endpoint" in codes
    assert "public-bind" in codes
    assert all(d["location"] == "url" for d in finding["details"])


def test_public_bind_ipv6_url_endpoint_flagged(monkeypatch, capsys):
    data = json.dumps({"mcpServers": {"x": {"serverUrl": "http://[::]:9000"}}}).encode()
    report = run(monkeypatch, capsys, data)
    finding = report["findings"][0]
    assert "public-bind" in finding["flags"]
    assert "insecure-endpoint" in finding["flags"]
    assert any(d["code"] == "public-bind" and d["location"] == "serverUrl" for d in finding["details"])


def test_public_bind_in_args_flagged(monkeypatch, capsys):
    server = {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-x", "--host", "0.0.0.0"]}
    data = json.dumps({"mcpServers": {"x": server}}).encode()
    report = run(monkeypatch, capsys, data)
    finding = report["findings"][0]
    assert finding["flags"] == ["public-bind", "unpinned-package"]
    assert finding["details"] == [{
        "code": "public-bind",
        "reason": "public bind indicator 0.0.0.0",
        "location": "args[3]",
        "excerpt": "0.0.0.0",
    }]


def test_public_bind_host_port_arg_flagged(monkeypatch, capsys):
    server = {"command": "srv", "args": ["--listen", "0.0.0.0:3001"]}
    data = json.dumps({"mcpServers": {"x": server}}).encode()
    report = run(monkeypatch, capsys, data)
    assert report["findings"][0]["flags"] == ["public-bind"]
    assert report["findings"][0]["details"][0]["location"] == "args[1]"


def test_inaddr_any_in_command_flagged(monkeypatch, capsys):
    server = {"command": "python -c 'bind(INADDR_ANY)'"}  # illustrative command text
    data = json.dumps({"mcpServers": {"x": server}}).encode()
    report = run(monkeypatch, capsys, data)
    assert report["findings"][0]["flags"] == ["public-bind"]
    assert report["findings"][0]["details"][0]["reason"] == "public bind indicator INADDR_ANY"


def test_non_public_addresses_not_flagged_as_public_bind(monkeypatch, capsys):
    cases = [
        {"command": "srv", "args": ["--host", "127.0.0.1"]},
        {"command": "srv", "args": ["--host", "localhost"]},
        {"command": "srv", "args": ["--host", "10.0.0.1"]},
        {"command": "srv", "args": ["--host", "192.168.1.2"]},
        {"command": "srv", "args": ["--url", "https://example.com:8080"]},
    ]
    for server in cases:
        data = json.dumps({"mcpServers": {"x": server}}).encode()
        report = run(monkeypatch, capsys, data)
        flags = report["findings"][0]["flags"] if report["findings"] else []
        assert "public-bind" not in flags
        assert "insecure-endpoint" not in flags


def test_existing_behavior_preserved_for_local_endpoints(monkeypatch, capsys):
    # Existing contract: localhost endpoints still report endpoint only.
    data = json.dumps({"mcpServers": {"x": {"url": "http://localhost:3000/mcp"}}}).encode()
    assert run(monkeypatch, capsys, data) == {
        "servers": 1, "findings": [{"server": 1, "flags": ["endpoint"]}]
    }
