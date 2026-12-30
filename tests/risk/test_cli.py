import hashlib
import json
import socket

import pytest
from typer.testing import CliRunner

from logsentinel.cli import app
from logsentinel.detection import engine as detection
from logsentinel.risk import engine
from logsentinel.risk.models import RiskAssessment
from logsentinel.synthetic import generate


def invoke(path, *args):
    return CliRunner().invoke(app, ["risk", "--input", str(path), *map(str, args)])


def test_redaction_and_json(tmp_path, monkeypatch):
    path = tmp_path / "private.jsonl"
    generate(path, 200)
    path.write_text(path.read_text().replace("demo-user-", "private\\u202e"))
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    monkeypatch.setattr(socket, "socket", lambda *a, **k: pytest.fail("network"))
    human = invoke(path)
    assert human.exit_code == 0
    for value in ("private", "\u202e", "demo-host", "192.0.2.", digest):
        assert value not in human.output
    for value in ("Showing 20 of 50", "Records S1#", "severity +", "Complete", "LS-003"):
        assert value in human.output
    result = invoke(path, "--input", path, "--config", "configs/risk.toml", "--json")
    assert result.exit_code == 0 and result.stdout.rstrip().endswith('"complete": true}')
    data = json.loads(result.stdout)
    assert data["evidence_digests"] == [digest] and data["formats"] == ["jsonl"]
    assert data["verified_evidence"] == data["repeated_imports"] == 1
    assert data["events"] == 200 and data["total_findings"] == 75
    assert data["incident_count"] == data["uncorrelated_findings"] == 25
    assert len(data["assessments"]) == data["total_assessments"] == 50
    assert data["risk_distribution"] == {"LOW": 25, "MEDIUM": 0, "HIGH": 25, "CRITICAL": 0}
    assert data["assessments"][0]["references"][0]["sha256"] == digest
    assert data["assessments"][-1]["subject_type"] == "finding"


def test_no_leads(tmp_path):
    path = tmp_path / "one.firewall"
    generate(path, 1)
    assert "Assessments 0" in invoke(path).stdout
    assert json.loads(invoke(path, "--json").stdout)["assessments"] == []


@pytest.mark.parametrize(
    ("fault", "code"),
    [
        ("malformed", "rejected_records"),
        ("modified", "source_changed"),
        ("partial", "partial_replay"),
        ("interrupt", "interrupted"),
        ("memory", "memory_exhausted"),
        ("max_assessments=1", "max_assessments"),
        ("correlation.max_candidate_comparisons=1", "max_candidate_comparisons"),
        ("correlation.max_total_events=12", "max_events"),
        ("correlation.max_files=1", "input_count"),
        ("secret=42", "invalid_risk_config"),
    ],
)
def test_incomplete_case(tmp_path, monkeypatch, fault, code):
    a, b = tmp_path / "a.jsonl", tmp_path / "b.jsonl"
    generate(a, 8)
    generate(b, 8, 43)
    args = ["--input", b, "--json"]
    ingest = detection.ingest
    prepare = engine._prioritize

    def replay(path, *, on_event, **kwargs):
        if path == b and fault == "interrupt":
            raise KeyboardInterrupt("secret")
        if path == b and fault == "partial":
            return ingest(path, **kwargs)
        return ingest(path, on_event=on_event, **kwargs)

    def late(*args):
        ranked = prepare(*args)
        if fault == "modified":
            a.write_bytes(b.read_bytes())
        if fault == "memory":
            raise MemoryError("secret")
        return ranked

    monkeypatch.setattr(detection, "ingest", replay)
    monkeypatch.setattr(engine, "_prioritize", late)
    if fault == "malformed":
        b.write_text("secret")
    if "=" in fault:
        config = tmp_path / "policy.toml"
        config.write_text(fault)
        args.extend(["--config", config])
    result = invoke(a, *args)
    assert result.exit_code == (1 if code == "rejected_records" else 2)
    assert not result.stdout and "secret" not in result.stderr
    error = json.loads(result.stderr)
    assert not error["complete"] and error["error"] == code


@pytest.mark.parametrize("error", [ValueError, KeyboardInterrupt, MemoryError, OSError])
def test_truncated_json(tmp_path, monkeypatch, error):
    path = tmp_path / "demo.jsonl"
    generate(path, 8)
    original = RiskAssessment.model_dump

    def broken(self, **kwargs):
        if self.subject_type == "finding":
            raise error("secret")
        return original(self, **kwargs)

    monkeypatch.setattr(RiskAssessment, "model_dump", broken)
    result = invoke(path, "--json")
    assert result.exit_code == 2 and "assessment_id" in result.stdout
    assert '"complete": true' not in result.stdout and "secret" not in result.output
    assert json.loads(result.stderr)["complete"] is False
    with pytest.raises(json.JSONDecodeError):
        json.loads(result.stdout)


def test_urgent_singleton_beyond_preview(tmp_path):
    path = tmp_path / "many.jsonl"
    generate(path, 168)
    spray = tmp_path / "spray.jsonl"
    spray.write_text(
        "".join(
            json.dumps(
                dict(
                    timestamp="2026-01-05T10:00:00Z",
                    user=f"test-{i}",
                    action="login",
                    outcome="failure",
                    source_ip="192.0.2.7",
                )
            )
            + "\n"
            for i in range(5)
        )
    )
    single = invoke(spray)
    assert single.stdout.count("finding  LS-002") == 1
    result = invoke(path, "--input", spray)
    assert "Uncorrelated high or critical severity findings 1" in result.stdout
    assert "22. MEDIUM 42/100  finding  LS-002" in result.stdout
    assert "Showing 21 of 43" in result.stdout
