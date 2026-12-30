import hashlib
import json
import socket
from dataclasses import replace
from datetime import UTC, datetime, timedelta

import pytest
from typer.testing import CliRunner

from logsentinel.cli import app
from logsentinel.detection.windows import IncompleteAnalysis
from logsentinel.ml import hybrid, sources
from logsentinel.ml.config import MLConfig
from logsentinel.ml.models import ScoredWindow
from logsentinel.risk.engine import assess

pytest.importorskip("sklearn")
inference = pytest.importorskip("logsentinel.ml.inference")


def write(path, day, count):
    with path.open("w") as stream:
        for i in range(count):
            for j in range(1 + i % 6):
                row = dict(
                    timestamp=(
                        datetime(2025, 1, day, 1, tzinfo=UTC) + timedelta(minutes=i * 5, seconds=j)
                    ).isoformat(),
                    action="login",
                    outcome="failure" if i % 2 else "success",
                    user="private\u202e",
                    host="internal",
                    source_ip="192.0.2.1",
                )
                print(json.dumps(row), file=stream)
    return path


@pytest.fixture
def files(tmp_path):
    return tuple(write(tmp_path / f"{i}.jsonl", i, n) for i, n in enumerate([50, 10, 24], 1))


def invoke(files, *args):
    a, b, c = files
    return CliRunner().invoke(
        app,
        [
            "ml",
            "analyze",
            "--train-input",
            str(a),
            "--calibration-input",
            str(b),
            "--input",
            str(c),
            *map(str, args),
        ],
    )


def test_verified_repeat_and_freeze(files):
    a, b, c = files
    cfg = MLConfig(trees=10, threshold=0)
    before = [hashlib.sha256(p.read_bytes()).hexdigest() for p in files]
    report = hybrid.analyze([a], [c], calibration=[b], config=cfg)
    repeat = hybrid.analyze([a, a], [c, c], calibration=[b], config=cfg)
    assert report.model == repeat.model and repeat.repeated_imports == 2
    assert report.windows == repeat.windows and report.risk == assess([c])
    ids = [uid for w in report.windows for uid in w.finding_ids]
    assert sorted(ids) == sorted(f.finding_id for f in report.findings)
    assert len(set(ids)) == len(ids) > 0
    assert {w.signal for w in report.windows} == {"ml_only", "corroborated"}
    assert before == [hashlib.sha256(p.read_bytes()).hexdigest() for p in files]
    assert report.model.fit_windows == 50 and report.model.calibration_windows == 10
    assert report.model.training[0].sha256 == before[0]
    assert len({w.anomaly_id for w in report.windows}) == 24
    # Future buckets cannot update the frozen model or earlier scores.
    write(c, 3, 28)
    later = hybrid.analyze([a], [c], calibration=[b], config=cfg)
    assert later.model == report.model
    assert [w.score for w in later.windows[:24]] == [w.score for w in report.windows]


def test_auto_tail_and_rule_only(files):
    a, _, c = files
    result = hybrid.analyze([a], [c], config=MLConfig(threshold=1, trees=10))
    assert result.model.fit_windows == 40 and result.model.calibration_windows == 10
    assert {w.signal for w in result.windows} == {"rule_only", "neither"}
    c.write_text(json.dumps(dict(timestamp="2026-01-01T00:00:00Z", action="other")))
    assert not hybrid.analyze([a], [c], config=MLConfig(trees=10)).windows


@pytest.mark.parametrize(
    ("setting", "error"),
    [
        ({"max_events": 5}, "max_events"),
        ({"max_bytes": 1}, "file_too_large"),
        ({"max_files": 2}, "max_files"),
        ({"max_windows": 2}, "max_windows"),
        ({"max_anomalies": 1, "threshold": 0}, "max_anomalies"),
    ],
)
def test_budgets(files, setting, error):
    a, b, c = files
    from logsentinel.evidence import IngestionError

    with pytest.raises((IncompleteAnalysis, IngestionError), match=error):
        hybrid.analyze([a], [c], calibration=[b], config=MLConfig(trees=10, **setting))


def test_separation_and_bad_secondary(files, tmp_path):
    a, b, c = files
    copy = tmp_path / "copy.jsonl"
    copy.write_bytes(a.read_bytes())
    for inputs, error in [((a, b, copy), "evidence_overlap"), ((a, c, b), "temporal_overlap")]:
        out = invoke(inputs, "--json")
        assert out.exit_code == 2 and not out.stdout and json.loads(out.stderr)["error"] == error
    copy.write_text("private")
    out = invoke(files, "--input", copy, "--json")
    assert out.exit_code == 1 and not out.stdout and "private" not in out.stderr


@pytest.mark.parametrize(
    "fault", ["replace", "modify", "memory", "interrupt", "partial", "invalid"]
)
def test_abort_after_processing(files, monkeypatch, tmp_path, fault):
    a, b, c = files
    original = inference.infer
    read = sources.ingest

    def fail(*args):
        output = original(*args)
        if fault == "replace":
            copy = tmp_path / "copy"
            copy.write_bytes(a.read_bytes())
            copy.replace(a)
        elif fault == "modify":
            b.write_text("private")
        elif fault == "memory":
            raise MemoryError("private")
        elif fault == "interrupt":
            raise KeyboardInterrupt("private")
        else:
            raise RuntimeError("private")
        return output

    def partial(path, **kwargs):
        if path == c:
            kwargs.pop("on_event")
        return read(path, **kwargs)

    if fault == "partial":
        monkeypatch.setattr(sources, "ingest", partial)
    else:
        monkeypatch.setattr(inference, "infer", fail)
    result = invoke(files, "--json")
    assert result.exit_code == 2 and not result.stdout and "private" not in result.stderr
    assert json.loads(result.stderr)["complete"] is False


def test_output_and_redaction(files, monkeypatch, tmp_path):
    cfg = tmp_path / "policy.toml"
    cfg.write_text("threshold=0.0\ntrees=10")
    monkeypatch.setattr(socket.socket, "connect", lambda *a: pytest.fail("network"))
    human = invoke(files, "--config", cfg)
    assert human.exit_code == 0 and "Showing 20" in human.stdout
    assert all(s not in human.stdout for s in ["private", "\u202e", "internal", "192.0.2."])
    out = invoke(files, "--config", cfg, "--json")
    data = json.loads(out.stdout)
    assert out.exit_code == 0 and out.stdout.rstrip().endswith('"complete": true}')
    assert data["anomaly_count"] == data["window_count"] == len(data["windows"]) == 24
    assert data["finding_count"] == len(data["findings"]) == data["corroborated_findings"]
    assert data["risk_assessments"] and out.stdout.isascii()

    def fail(*a, **kw):
        raise ValueError("private")

    monkeypatch.setattr(ScoredWindow, "model_dump", fail)
    out = invoke(files, "--config", cfg, "--json")
    assert out.exit_code == 2 and '"windows": [' in out.stdout
    assert '"complete": true' not in out.stdout and "private" not in out.stderr


def test_rule_boundary(files, monkeypatch):
    a, b, c = files
    original = sources.ingest

    def altered(path, **kwargs):
        info = original(path, **kwargs)
        return replace(info, sha256="0" * 64)

    monkeypatch.setattr(sources, "ingest", altered)
    result = invoke([a, b, c])
    assert result.exit_code == 2 and json.loads(result.stderr)["error"] == "source_changed"
