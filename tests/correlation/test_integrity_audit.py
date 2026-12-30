"""Fault injection at the multi-source publication boundary."""

import json
from contextlib import contextmanager
from dataclasses import replace

import pytest
from typer.testing import CliRunner

from logsentinel.cli import app
from logsentinel.correlation import engine
from logsentinel.detection.windows import IncompleteAnalysis
from logsentinel.synthetic import generate


@pytest.mark.parametrize("change", ["replace", "remove", "rewrite"])
def test_change_between_descriptor_exits(tmp_path, monkeypatch, change):
    first, last = tmp_path / "first.jsonl", tmp_path / "last.jsonl"
    generate(first, 8)
    generate(last, 8, seed=43)
    original = engine.evidence
    closed = []

    @contextmanager
    def interleave(path, limits):
        with original(path, limits) as source:
            yield source
        closed.append(path)
        if path == last:
            if change == "replace":
                copy = tmp_path / "copy.jsonl"
                copy.write_bytes(last.read_bytes())
                copy.replace(last)
            elif change == "remove":
                last.unlink()
            else:
                last.write_bytes(first.read_bytes())

    monkeypatch.setattr(engine, "evidence", interleave)
    args = ["correlate", "--input", str(first), "--input", str(last), "--json"]
    result = CliRunner().invoke(app, args)
    assert closed == [last, first]
    assert result.exit_code == 2 and not result.stdout
    error = json.loads(result.stderr)
    assert not error["complete"] and error["error"] in {"source_changed", "source_io_error"}


def test_memory_exhaustion_during_input_enumeration():
    def unavailable():
        yield from ()
        raise MemoryError("private")

    with pytest.raises(IncompleteAnalysis, match="^memory_exhausted$"):
        engine.correlate(unavailable())


def test_repeated_findings_do_not_inflate_case_counts(tmp_path, monkeypatch):
    path = tmp_path / "sample.jsonl"
    generate(path, 8)
    baseline = engine.correlate([path])
    analysis = engine.analyze(path)
    doubled = replace(analysis, findings=analysis.findings * 2)
    monkeypatch.setattr(engine, "analyze", lambda *args, **kwargs: doubled)
    assert engine.correlate([path]) == baseline


def test_conflicting_repeated_analysis_withholds_report(tmp_path, monkeypatch):
    path = tmp_path / "sample.jsonl"
    generate(path, 8)
    analysis = engine.analyze(path)
    imports = iter([analysis, replace(analysis, findings=analysis.findings[:-1])])
    monkeypatch.setattr(engine, "analyze", lambda *args, **kwargs: next(imports))
    with pytest.raises(IncompleteAnalysis, match="conflicting_analysis"):
        engine.correlate([path, path])
