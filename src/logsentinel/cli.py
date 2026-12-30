"""Command-line entry point."""

from importlib.metadata import version

import typer

app = typer.Typer(no_args_is_help=True, add_completion=False)


@app.callback()
def main() -> None:
    """LogSentinel offline security log forensics."""


@app.command("version")
def show_version() -> None:
    """Show the installed release."""
    typer.echo(f"LogSentinel {version('logsentinel')}")
