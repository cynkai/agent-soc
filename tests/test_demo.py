import socket
import subprocess

from agent_soc import cli, replay


def test_demo_is_offline(tmp_path, monkeypatch, capsys):
    def forbidden(*args, **kwargs):
        raise AssertionError("Demo must use only bundled events")

    for name in ("discover_latest", "list_sessions", "analyze", "load_policy"):
        monkeypatch.setattr(cli, name, forbidden)
    monkeypatch.setattr(replay, "load_sessions", forbidden)
    monkeypatch.setattr(socket, "socket", forbidden)
    monkeypatch.setattr(subprocess, "Popen", forbidden)
    assert cli.main(["demo", "-o", str(tmp_path / "demo.html")]) == 0
    assert "Synthetic demo" in capsys.readouterr().out
