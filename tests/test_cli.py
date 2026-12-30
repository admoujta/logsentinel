from importlib.metadata import version

from typer.testing import CliRunner

from logsentinel.cli import app


def test_version():
    result = CliRunner().invoke(app, ["version"])
    assert result.exit_code == 0
    assert result.stdout.strip() == f"LogSentinel {version('logsentinel')}"


def test_unknown_command():
    assert CliRunner().invoke(app, ["invalid"]).exit_code == 2
