"""Independent checks at the evidence, configuration and scoring boundaries."""

import hashlib
import json
from fractions import Fraction

import pytest
from pydantic import ValidationError

from logsentinel.detection import engine as detection
from logsentinel.detection.windows import IncompleteAnalysis
from logsentinel.risk import engine
from logsentinel.risk.config import RiskConfig, load_config
from logsentinel.risk.engine import assess
from logsentinel.synthetic import generate

from .test_cli import invoke
from .test_engine import burst, row


@pytest.mark.parametrize(
    ("weights", "maximum"),
    [
        ((40, 25, 20, 15), 90),
        ((31, 17, 23, 29), 92),
        ((0, 25, 60, 15), 100),
        ((100, 0, 0, 0), 75),
    ],
)
def test_factors_and_ceiling(tmp_path, weights, maximum):
    path = tmp_path / "sequence.jsonl"
    cfg = RiskConfig(
        weights=dict(
            zip(("severity", "correlation", "frequency", "context"), weights, strict=True)
        ),
        thresholds={"medium": 1, "high": 75, "critical": 90},
        sensitive_accounts=["demo"],
        critical_assets=["lab"],
    )
    previous = 0
    for n in range(3, 13):
        path.write_text(burst(n) + row(13, "success"))
        (item,) = assess([path], config=cfg).assessments
        ratios = (Fraction(3, 4), 1, min(1, Fraction(n, 8)), 1)
        expected = [int(w * r) for w, r in zip(weights, ratios, strict=True)]
        assert [f.points for _, f in item.factors] == expected
        assert previous <= item.score == sum(expected) <= maximum
        assert item.classification == (
            "CRITICAL" if item.score >= 90 else "HIGH" if item.score >= 75 else "MEDIUM"
        )
        previous = item.score
    assert previous == maximum


def test_context_identity_and_fingerprint(tmp_path):
    path = tmp_path / "accounts.jsonl"
    qualified = r"EXAMPLE\operator"
    path.write_text(
        row(0, "success", qualified, "lab")
        + row(1, "success", qualified, "other")
        + row(2, "success", "operator", "lab")
        + row(3, "success", "Administrator", None)
        + row(4, "success", qualified.lower(), "other")
    )
    policy = tmp_path / "scope.toml"
    policy.write_text("critical_assets=['lab']\nsensitive_accounts=['EXAMPLE\\operator']")
    cfg = load_config(policy)
    # Construct the canonical policy without serializing the risk model.
    assert (
        cfg.policy_id
        == hashlib.sha256(
            json.dumps(
                dict(
                    weights=dict(severity=40, correlation=25, frequency=20, context=15),
                    thresholds=dict(medium=30, high=60, critical=80),
                    frequency_saturation=8,
                    critical_assets=["lab"],
                    sensitive_accounts=[qualified],
                    max_assessments=60000,
                    correlation=cfg.correlation.model_dump(mode="json"),
                ),
                sort_keys=True,
                separators=(",", ":"),
            ).encode()
        ).hexdigest()
    )
    case = assess([path], config=cfg)
    items = {a.references[0].ordinal: a for a in case.assessments}
    assert [items[i].factors.context.points for i in range(1, 6)] == [15, 9, 9, 3, 3]
    assert items[4].missing_context == ("asset_criticality", "account_sensitivity")
    for item in case.assessments:
        key = f"risk/1.0/{cfg.policy_id}/finding/{item.subject_id}"
        assert hashlib.sha256(key.encode()).hexdigest() == item.assessment_id
    output = invoke(path, "--config", policy)
    assert output.exit_code == 0 and "operator" not in output.stdout


@pytest.mark.parametrize("control", ["\\u001b", "\\u009b", "\\u007f", "\\u0000", "\\n"])
def test_control_characters_in_policy(tmp_path, control):
    path = tmp_path / "events.jsonl"
    generate(path, 8)
    policy = tmp_path / "policy.toml"
    policy.write_text(f'sensitive_accounts=["private{control}value"]')
    result = invoke(path, "--config", policy, "--json")
    assert result.exit_code == 2 and not result.stdout and "private" not in result.stderr
    assert json.loads(result.stderr)["error"] == "invalid_risk_config"


def test_exact_limits(tmp_path):
    path = tmp_path / "events.jsonl"
    generate(path, 16)
    policy = tmp_path / "capacity.toml"
    policy.write_bytes(b"max_assessments=4\n#".ljust(65536))
    assert len(assess([path], config=load_config(policy)).assessments) == 4
    with pytest.raises(IncompleteAnalysis, match="max_assessments"):
        assess([path], config=RiskConfig(max_assessments=3))
    with pytest.raises(ValidationError):
        RiskConfig(critical_assets=[str(i) for i in range(1025)])


def test_distinct_incidents_can_share_physical_observations(tmp_path):
    a, b = tmp_path / "bursts.jsonl", tmp_path / "sessions.jsonl"
    # Expire exactly the oldest failure to cross the threshold again.
    a.write_text(burst(5) + row(1).replace("01:00:01", "01:01:01"))
    b.write_text((row(2, "success") + row(3, "success")).replace("01:00:", "01:01:"))
    case = assess([a, b, b])
    x, y = case.assessments
    assert case.incident_count == 2 and case.total_findings == 4
    assert len(set(x.references) & set(y.references)) == 4
    assert len(set(x.finding_ids + y.finding_ids)) == 4
    assert x.score == y.score == 50
    assert x.factors.frequency.points == y.factors.frequency.points == 12
    data = json.loads(invoke(a, "--input", b, "--json").stdout)
    assert data["total_assessments"] == 2 and "total_risk" not in data


def test_independent_files_are_conservatively_counted(tmp_path):
    a, b = tmp_path / "first.jsonl", tmp_path / "next.jsonl"
    a.write_text(burst(5))
    b.write_text(row(7) + row(8) + row(9) + row(10, "success"))
    (item,) = assess([a, b]).assessments
    assert len(item.references) == 9
    assert item.factors.frequency.points == 12  # Five rather than eight failures.


@pytest.mark.parametrize("fault", ["replace", "remove", "replay", "allocation"])
def test_publication_after_late_failure(tmp_path, monkeypatch, fault):
    a, b = tmp_path / "first.jsonl", tmp_path / "last.jsonl"
    generate(a, 8)
    generate(b, 8, 43)
    original = engine._signals
    ingest = detection.ingest

    def during_scoring(*args):
        monkeypatch.setattr(engine, "_signals", original)
        if fault == "replace":
            replacement = tmp_path / "copy"
            replacement.write_bytes(a.read_bytes())
            replacement.replace(a)
        elif fault == "remove":
            b.unlink()
        elif fault == "allocation":
            raise MemoryError("private")
        return original(*args)

    def interrupt(path, *, on_event, **kwargs):
        def stage(ordinal, event):
            on_event(ordinal, event)
            if path == b and fault == "replay" and ordinal == 2:
                raise KeyboardInterrupt("private")

        return ingest(path, on_event=stage, **kwargs)

    monkeypatch.setattr(engine, "_signals", during_scoring)
    monkeypatch.setattr(detection, "ingest", interrupt)
    result = invoke(a, "--input", b, "--json")
    assert result.exit_code == 2 and not result.stdout and "private" not in result.stderr
    error = json.loads(result.stderr)
    assert error["complete"] is False
    # Removal can change the open inode before the final path lookup.
    assert (
        error["error"]
        in {
            "replace": {"source_changed"},
            "remove": {"source_io_error", "source_changed"},
            "replay": {"interrupted"},
            "allocation": {"memory_exhausted"},
        }[fault]
    )
