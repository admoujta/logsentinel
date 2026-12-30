"""Fault injection at the replay boundary, before any ordered analysis."""

import json

import pytest
from typer.testing import CliRunner

from logsentinel.cli import app
from logsentinel.detection import engine
from logsentinel.synthetic import generate


@pytest.mark.parametrize("fault", ["repeat", "swap", "gap", "change", "interrupt"])
def test_faulted_delivery_never_publishes(tmp_path, monkeypatch, fault):
    path = tmp_path / "source.jsonl"
    generate(path, 16)
    original = engine.ingest

    def simulate(path, *, on_event, **options):
        def deliver(ordinal, event):
            if fault == "swap":
                ordinal = {5: 6, 6: 5}.get(ordinal, ordinal)
            if ordinal == 15:
                if fault == "repeat":
                    ordinal = 14
                elif fault == "gap":
                    ordinal = 99
                elif fault == "change":
                    path.write_bytes(b"modified")
                elif fault == "interrupt":
                    raise KeyboardInterrupt
            on_event(ordinal, event)

        return original(path, on_event=deliver, **options)

    monkeypatch.setattr(engine, "ingest", simulate)
    monkeypatch.setattr(engine, "Detector", lambda *_: pytest.fail("started rules"))
    result = CliRunner().invoke(app, ["analyze", "--input", str(path), "--json"])
    assert result.exit_code != 0 and result.stdout == ""
    if fault != "interrupt":
        error = json.loads(result.stderr)
        assert error["complete"] is False
        assert error["error"] == ("source_changed" if fault == "change" else "partial_replay")
