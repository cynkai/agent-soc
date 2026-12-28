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


def _flags(report):
    return [f for finding in report.get("findings", []) for f in finding["flags"]]


def _details(report):
    return [d for finding in report.get("findings", []) for d in finding.get("details", [])]


def test_package_exec_launchers_flagged_with_details(monkeypatch, capsys):
    # Pinned + auto-yes is the high-signal gap not already covered by unpinned-package.
    cases = [
        {"command": "npx", "args": ["-y", "@scope/pkg@1.2.3"]},
        {"command": "npx", "args": ["--yes", "pkg@1.2.3"]},
        {"command": "bunx", "args": ["-y", "some-server@1.0.0"]},
        {"command": "npm", "args": ["exec", "-y", "pkg@3.2.1"]},
        {"command": "npm", "args": ["exec", "--yes", "@scope/pkg@1.2.3"]},
    ]
    for server in cases:
        data = json.dumps({"mcpServers": {"s": server}}).encode()
        report = run(monkeypatch, capsys, data)
        finding = report["findings"][0]
        assert "supply-chain-exec" in finding["flags"]
        details = finding.get("details", [])
        assert any(d["code"] == "supply-chain-exec" for d in details)
        detail = [d for d in details if d["code"] == "supply-chain-exec"][0]
        assert detail["location"] == "command"
        assert "fetch and run code at startup" in detail["reason"]
        assert "(auto-confirmed)" in detail["reason"]
        assert detail["excerpt"]
        assert len(detail["excerpt"]) <= 120


def test_deno_run_remote_url_flagged(monkeypatch, capsys):
    cases = [
        {"command": "deno", "args": ["run", "-A", "https://example.com/server.ts"]},
        {"command": "deno", "args": ["run", "http://example.com/server.ts"]},
        {"command": "deno", "args": ["run", "--allow-net", "https://deno.land/x/mcp/mod.ts"]},
    ]
    for server in cases:
        data = json.dumps({"mcpServers": {"s": server}}).encode()
        report = run(monkeypatch, capsys, data)
        finding = report["findings"][0]
        assert "supply-chain-exec" in finding["flags"]
        detail = [d for d in finding["details"] if d["code"] == "supply-chain-exec"][0]
        assert "remote URL" in detail["reason"]


def test_unpinned_launchers_still_flagged(monkeypatch, capsys):
    # Existing unpinned-package behavior remains; we do not require duplicate flags/details.
    server = {"command": "npx", "args": ["-y", "some-server@latest"]}
    data = json.dumps({"mcpServers": {"s": server}}).encode()
    report = run(monkeypatch, capsys, data)
    assert report["findings"][0]["flags"] == ["unpinned-package"]


def test_supply_chain_safe_lookalikes_not_flagged(monkeypatch, capsys):
    safe = [
        {"command": "node", "args": ["server.js"]},
        {"command": "python", "args": ["-m", "my_server"]},
        {"command": "./local-server", "args": ["--stdio"]},
        {"command": "/usr/local/bin/my-mcp", "args": []},
        {"command": "npx", "args": ["--no-install", "some-server"]},
        {"command": "npx", "args": ["--no-install", "some-server@1.2.3"]},
        {"command": "npx", "args": ["@scope/pkg@1.2.3"]},  # pinned, no auto-confirm
        {"command": "bunx", "args": ["--no-install", "pkg@1.2.3"]},
        {"command": "bunx", "args": ["some-server@1.0.0"]},  # pinned, no auto-confirm
        {"command": "npx", "args": ["./local-server"]},
        {"command": "npx", "args": ["/tmp/local-server"]},
        {"command": "uvx", "args": ["./local-package"]},
        {"command": "deno", "args": ["run", "--allow-net", "server.ts"]},
        {"command": "deno", "args": ["run", "./server.ts"]},
        {"command": "docker", "args": ["run", "img"]},
        {"command": "npm", "args": ["start"]},
        {"command": "pnpm", "args": ["start"]},
    ]
    for server in safe:
        data = json.dumps({"mcpServers": {"s": server}}).encode()
        report = run(monkeypatch, capsys, data)
        assert all("supply-chain-exec" not in f["flags"] for f in report.get("findings", [])), server
        assert all(d.get("code") != "supply-chain-exec" for d in _details(report)), server


def test_supply_chain_details_redacted_and_bounded(monkeypatch, capsys):
    secret = "sk-SECRET1234567890"
    server = {"command": "npx", "args": ["-y", "pkg@1.2.3", "--token", secret]}
    data = json.dumps({"mcpServers": {"s": server}}).encode()
    code, out = invoke(monkeypatch, capsys, data, "mcp")
    assert code == 0
    assert secret not in out
    report = json.loads(out)
    detail = [d for d in report["findings"][0]["details"] if d["code"] == "supply-chain-exec"][0]
    assert secret not in detail["excerpt"]
    assert "REDACTED" in detail["excerpt"] or "sk-SECRET" not in detail["excerpt"]
    assert len(detail["excerpt"]) <= 120
