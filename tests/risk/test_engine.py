import hashlib
import json
from dataclasses import replace

import pytest
from pydantic import ValidationError

from logsentinel.correlation import engine
from logsentinel.detection.windows import IncompleteAnalysis
from logsentinel.risk.config import RiskConfig
from logsentinel.risk.engine import assess
from logsentinel.risk.models import RiskAssessment
from logsentinel.synthetic import generate


def row(second, outcome="failure", user="demo", host="lab", hour=1):
    return (
        json.dumps(
            dict(
                timestamp=f"2026-01-05T{hour:02}:00:{second:02}Z",
                host=host,
                source_ip="192.0.2.1",
                user=user,
                action="login",
                outcome=outcome,
                record_number=999,
            )
        )
        + "\n"
    )


def burst(count, **kwargs):
    return "".join(row(i, **kwargs) for i in range(count))


def test_overlapping_samples_and_context(tmp_path):
    path = tmp_path / "triple.jsonl"
    path.write_text(burst(5) + row(6, "success") * 2)
    before = path.read_bytes()
    case = assess([path, path])
    assert case.events == 7 and case.total_findings == 3 and case.repeated_imports == 1
    (item,) = case.assessments
    assert item == assess([path]).assessments[0]
    assert item.subject_id == engine.correlate([path]).incidents[0].incident_id
    assert item.rule_ids == ("LS-001", "LS-003", "LS-004")
    assert item.evidence_digests == (hashlib.sha256(before).hexdigest(),)
    assert [r.ordinal for r in item.references] == list(range(1, 7))
    assert [f.points for _, f in item.factors] == [30, 25, 12, 3]
    assert item.score == 70 and item.classification == "HIGH"
    assert item.missing_context == ("asset_criticality", "account_sensitivity")
    policy = RiskConfig(critical_assets=["lab"], sensitive_accounts=["demo"])
    (elevated,) = assess([path], config=policy).assessments
    assert elevated.missing_context == () and elevated.score == 82
    assert elevated.classification == "CRITICAL"
    assert elevated.subject_id == item.subject_id
    assert elevated.assessment_id != item.assessment_id
    assert path.read_bytes() == before


def test_saturation_and_monotonic_recovery(tmp_path):
    path = tmp_path / "sequence.jsonl"
    scores = []
    for count in (3, 4, 5, 7, 8, 9, 30):
        path.write_text(burst(count, hour=12) + row(31, "success", hour=12))
        (item,) = assess([path]).assessments
        scores.append(item.score)
    assert scores == [62, 65, 67, 72, 75, 75, 75]
    assert item.factors.frequency.points == 20
    assert len(item.references) == 10


def test_cross_file_support_and_stable_order(tmp_path):
    a, b = tmp_path / "a.jsonl", tmp_path / "b.jsonl"
    a.write_text(burst(5))
    b.write_text(row(6, "success"))
    case = assess([a, b])
    (item,) = case.assessments
    assert len(item.references) == 6 and len(item.evidence_digests) == 2
    assert item.factors.correlation.points == 15
    assert case == assess([b, a])
    # An overlapping export repeats failures in another digest.
    b.write_text(burst(3) + row(6, "success"))
    (overlap,) = assess([b, a]).assessments
    assert len(overlap.references) == 9
    assert overlap.factors.frequency.points == item.factors.frequency.points
    assert overlap.score == 70


def test_spray_missing_context_and_ties(tmp_path):
    a, b = tmp_path / "a.jsonl", tmp_path / "b.jsonl"
    a.write_text("".join(row(i, user=str(i), host=None) for i in range(5)))
    b.write_text(row(7, "success") + row(8, "success"))
    cfg = RiskConfig(critical_assets=["LAB"], sensitive_accounts=["0"])
    case = assess([a, b], config=cfg)
    assert case == assess([b, a], config=cfg)
    spray, left, right = case.assessments
    assert spray.rule_ids == ("LS-002",) and spray.subject_type == "finding"
    assert spray.score == 42 and spray.factors.severity.points == 30
    assert spray.factors.correlation.points == 0
    assert left.factors is right.factors and left.references != right.references
    assert left.score == right.score == 13 and left.subject_id < right.subject_id
    assert all(len(a.missing_context) == 2 for a in case.assessments)
    assert case.uncorrelated_findings == case.total_findings == 3


def test_custom_config_and_disabled_grouping(tmp_path):
    path = tmp_path / "sample.jsonl"
    path.write_text(burst(5) + row(6, "success"))
    cfg = RiskConfig(
        weights={"severity": 0, "frequency": 100, "context": 0, "correlation": 0},
        frequency_saturation=5,
        correlation={"enabled_strategies": []},
    )
    results = assess([path], config=cfg).assessments
    assert [item.score for item in results] == [100, 100, 0]
    assert all(item.subject_type == "finding" for item in results)


@pytest.mark.parametrize("fault", ["lost", "duplicate", "reused"])
def test_invalid_partition(tmp_path, monkeypatch, fault):
    path = tmp_path / "sample.jsonl"
    generate(path, 8)
    group = engine._group

    def invalid(*args):
        case = group(*args)
        if fault == "reused":
            return replace(case, incidents=case.incidents * 2)
        return replace(
            case, uncorrelated_ids=case.uncorrelated_ids * (2 if fault == "duplicate" else 0)
        )

    monkeypatch.setattr(engine, "_group", invalid)
    with pytest.raises(IncompleteAnalysis, match="invalid_partition"):
        assess([path])


def test_frozen_provenance(tmp_path):
    path = tmp_path / "sample.jsonl"
    path.write_text(row(1, "success"))
    (item,) = assess([path]).assessments
    with pytest.raises(ValidationError):
        item.factors.context.points = 10
    raw = item.model_dump(exclude_computed_fields=True)
    assert RiskAssessment.model_validate(raw) == item
    for changes in (
        {"references": item.references * 2},
        {"finding_ids": item.finding_ids * 2},
        {"subject_id": "f" * 64},
        {"subject_type": "incident"},
        {"score": 100},
        {"missing_context": item.missing_context * 2},
    ):
        with pytest.raises(ValidationError):
            RiskAssessment.model_validate(raw | changes)
