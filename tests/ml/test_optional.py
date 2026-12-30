import json
import sys

from typer.testing import CliRunner

from logsentinel.cli import app


def test_optional_dependencies(monkeypatch):
    monkeypatch.setitem(sys.modules, "sklearn", None)
    runner = CliRunner()
    assert runner.invoke(app, ["version"]).exit_code == 0
    result = runner.invoke(
        app, ["ml", "analyze", "--train-input", "private", "--input", "private", "--json"]
    )
    assert result.exit_code == 2 and not result.stdout and "private" not in result.stderr
    assert json.loads(result.stderr)["error"] == "ml_dependencies_missing"
