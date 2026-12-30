import json
import tomllib
from types import SimpleNamespace

import pytest
from typer.testing import CliRunner

from logsentinel.cli import app
from logsentinel.dashboard import launcher
from logsentinel.evidence import IngestionError
from logsentinel.storage.connection import StoreError, status


def test_isolated_launcher(tmp_path, monkeypatch):
    path = tmp_path / "test.db"
    args = ["dashboard", "--db", str(path), "--port", "9876", "--evidence-root", str(tmp_path)]
    runner = CliRunner()
    monkeypatch.setattr(launcher, "available", lambda *names: False)
    assert runner.invoke(app, args).exit_code == 2
    monkeypatch.setattr(launcher, "available", lambda *names: True)
    monkeypatch.setenv("STREAMLIT_SERVER_ADDRESS", "0.0.0.0")

    def run(argv, *, cwd, env, check):
        assert not check and argv[-1] == "9876" and "-I" in argv
        assert "STREAMLIT_SERVER_ADDRESS" not in env
        assert json.loads(env[launcher.SETTINGS])["port"] == 9876
        assert json.loads(env[launcher.SETTINGS])["db"] == str(path)
        config = tomllib.loads((cwd / ".streamlit/config.toml").read_text())
        server = config["server"]
        assert server["address"] == "127.0.0.1" and server["allowedHosts"] == ["127.0.0.1"]
        assert server["enableCORS"] and server["enableXsrfProtection"]
        assert not config["browser"]["gatherUsageStats"]
        return SimpleNamespace(returncode=0)

    monkeypatch.setattr(launcher.subprocess, "run", run)
    assert runner.invoke(app, args).exit_code == 0 and not path.exists()
    status(path, initialize=True)
    assert runner.invoke(app, args).exit_code == 0
    assert runner.invoke(app, args[:-2]).exit_code == 0
    assert runner.invoke(app, [*args, "--port", "0"]).exit_code == 2
    assert runner.invoke(app, ["dashboard", "--db", "bad.log"]).exit_code == 2
    monkeypatch.setattr(launcher, "serve", lambda *args: 1)
    assert runner.invoke(app, args).exit_code == 2

    def stop(*args):
        raise KeyboardInterrupt

    monkeypatch.setattr(launcher, "serve", stop)
    assert runner.invoke(app, args).exit_code == 0


def test_browser_input(tmp_path):
    work = launcher.Workspace(db=tmp_path / "a.db", root=tmp_path)
    p = tmp_path / "sample.jsonl"
    assert work.source("sample.jsonl") == p
    (tmp_path / "alias").symlink_to(p)
    (tmp_path / "link").symlink_to(tmp_path, target_is_directory=True)
    for path in (
        "../bad",
        "alias",
        "link/test",
        "/root",
        "a\\b",
        "a\n",
        "https://bad",
        "file:x",
        "",
    ):
        with pytest.raises((StoreError, IngestionError, OSError)):
            work.source(path)
    assert launcher.available("typer") and not launcher.available("missing_logsentinel_package")
