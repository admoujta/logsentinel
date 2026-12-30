"""Command-line entry point."""

import json
from collections import Counter
from dataclasses import asdict
from importlib.metadata import version
from pathlib import Path
from typing import Annotated, Never

import typer

from logsentinel.events import SecurityEvent
from logsentinel.evidence import IngestionError, Limits
from logsentinel.ingestion import DEFAULT_LIMITS, ingest
from logsentinel.parsers import Format
from logsentinel.synthetic import MAX_ROWS, generate

app = typer.Typer(no_args_is_help=True, add_completion=False)


@app.callback()
def main() -> None:
    """LogSentinel offline security log forensics."""


@app.command("version")
def show_version() -> None:
    """Show the installed release."""
    typer.echo(f"LogSentinel {version('logsentinel')}")


Input = Annotated[Path, typer.Option("--input", help="Local evidence file.")]
FileLimit = Annotated[int, typer.Option("--max-file-bytes", min=1)]
RecordLimit = Annotated[int, typer.Option("--max-record-bytes", min=1)]
Parser = Annotated[
    str | None,
    typer.Option("--format", help="Override inference: csv, json, jsonl, ndjson, ssh, firewall."),
]


def _fail(error: IngestionError) -> Never:
    typer.echo(json.dumps({"complete": False, "error": str(error)}), err=True)
    raise typer.Exit(2)


@app.command("generate")
def generate_command(
    output: Annotated[Path, typer.Option("--output", help="New file with a supported extension.")],
    rows: Annotated[int, typer.Option(min=1, max=MAX_ROWS)] = 10000,
    seed: Annotated[int, typer.Option()] = 42,
) -> None:
    """Generate deterministic synthetic records without overwriting files."""
    try:
        generate(output, rows, seed)
    except IngestionError as exc:
        _fail(exc)
    typer.echo(json.dumps({"generated": rows, "seed": seed}))


def _run(path: Path, name: str | None, limits: Limits, *, summarize: bool) -> None:
    outcomes: Counter[str] = Counter()

    def count(_ordinal: int, event: SecurityEvent) -> None:
        outcomes[event.outcome] += 1

    try:
        fmt = None
        if name is not None:
            try:
                fmt = Format.JSONL if name == "ndjson" else Format(name)
            except ValueError:
                raise IngestionError("unsupported_format") from None
        result = ingest(path, fmt=fmt, limits=limits, on_event=count if summarize else None)
    except IngestionError as exc:
        _fail(exc)
    report = asdict(result)
    report["complete"] = True
    if summarize:
        report["outcomes"] = dict(outcomes)
    typer.echo(json.dumps(report))
    if result.rejected:
        raise typer.Exit(1)


@app.command("validate")
def validate_command(
    path: Input,
    fmt: Parser = None,
    max_file_bytes: FileLimit = DEFAULT_LIMITS.file_bytes,
    max_record_bytes: RecordLimit = DEFAULT_LIMITS.record_bytes,
) -> None:
    """Verify integrity and validate records without retaining events."""
    _run(path, fmt, Limits(max_file_bytes, max_record_bytes), summarize=False)


@app.command("ingest")
def ingest_command(
    path: Input,
    fmt: Parser = None,
    max_file_bytes: FileLimit = DEFAULT_LIMITS.file_bytes,
    max_record_bytes: RecordLimit = DEFAULT_LIMITS.record_bytes,
) -> None:
    """Stream normalized events into an in-memory outcome summary."""
    _run(path, fmt, Limits(max_file_bytes, max_record_bytes), summarize=True)
