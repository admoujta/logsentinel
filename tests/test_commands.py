import json

import pytest
from typer.testing import CliRunner

from logsentinel.cli import app
from logsentinel.evidence import IngestionError

runner = CliRunner()


@pytest.mark.parametrize("ext", ["csv", "json", "jsonl", "ndjson", "ssh", "firewall"])
def test_commands(tmp_path, ext):
    path = str(tmp_path / "synthetic" / f"events.{ext}")
    args = ["generate", "--rows", "8", "--seed", "42", "--output", path]
    generated = runner.invoke(app, args)
    assert generated.exit_code == 0
    assert json.loads(generated.stdout) == {"generated": 8, "seed": 42}
    assert runner.invoke(app, args).exit_code == 2
    validated = runner.invoke(app, ["validate", "--input", path])
    ingested = runner.invoke(app, ["ingest", "--input", path])
    assert validated.exit_code == ingested.exit_code == 0
    summary = json.loads(ingested.stdout)
    assert sum(summary.pop("outcomes").values()) == summary["accepted"] == 8
    assert summary["complete"]
    assert json.loads(validated.stdout) == summary
    assert "demo-user" not in ingested.output


def test_mixed_input(tmp_path):
    path = tmp_path / "private-name"
    path.write_bytes(b'{"timestamp":"2026-01-01T00:00:00Z","action":"login"}\nPRIVATE\n')
    args = ["ingest", "--input", str(path), "--format", "ndjson"]
    result = runner.invoke(app, args)
    assert result.exit_code == 1
    summary = json.loads(result.stdout)
    assert summary["outcomes"] == {"unknown": 1}
    assert summary["examples"] == [{"ordinal": 2, "code": "invalid_json"}]
    assert "PRIVATE" not in result.output
    small = runner.invoke(app, [*args, "--max-record-bytes", "3"])
    assert json.loads(small.stdout)["reasons"] == {"record_too_large": 2}


@pytest.mark.parametrize(
    ("args", "code"),
    [
        (["--max-file-bytes", "1"], "file_too_large"),
        (["--format", "bad"], "unsupported_format"),
        (["--format", "json"], "invalid_json_document"),
    ],
)
def test_fatal(tmp_path, args, code):
    path = tmp_path / "PRIVATE.jsonl"
    path.write_text("PRIVATE")
    result = runner.invoke(app, ["validate", "--input", str(path), *args])
    assert result.exit_code == 2
    assert result.stdout == ""
    assert "PRIVATE" not in result.output
    assert json.loads(result.stderr) == {"complete": False, "error": code}


def test_integrity_error_no_success(tmp_path, monkeypatch):
    def fail(*args, **kwargs):
        raise IngestionError("source_changed")

    monkeypatch.setattr("logsentinel.cli.ingest", fail)
    result = runner.invoke(app, ["ingest", "--input", str(tmp_path / "test.csv")])
    assert result.exit_code == 2
    assert result.stdout == ""
    assert json.loads(result.stderr)["error"] == "source_changed"


@pytest.mark.parametrize("command", ["ingest", "validate"])
def test_actual_integrity_failure_withholds_summary(tmp_path, monkeypatch, command):
    import logsentinel.ingestion as pipeline

    path = tmp_path / "demo.ndjson"
    path.write_text('{"timestamp":"2026-01-01T00:00:00Z","action":"demo"}')
    parse = pipeline.parse_record

    def replace_after_parse(*args):
        parsed = parse(*args)
        path.unlink()
        return parsed

    monkeypatch.setattr(pipeline, "parse_record", replace_after_parse)
    result = runner.invoke(app, [command, "--input", str(path)])
    assert result.exit_code == 2
    assert result.stdout == ""
    assert json.loads(result.stderr) == {"complete": False, "error": "source_changed"}
