import hashlib
from dataclasses import replace

import pytest
from pydantic import ValidationError

from logsentinel.correlation import engine
from logsentinel.detection.windows import IncompleteAnalysis
from logsentinel.risk.engine import assess
from logsentinel.risk.models import RiskAssessment
from logsentinel.synthetic import generate


def test_incident_identity_must_match_members(tmp_path):
    path = tmp_path / "demo.jsonl"
    generate(path, 8)
    item, other = assess([path]).assessments
    expected = "incident/1.0/" + "/".join(sorted(item.finding_ids))
    assert item.subject_id == hashlib.sha256(expected.encode()).hexdigest()
    raw = item.model_dump(exclude_computed_fields=True)
    assert RiskAssessment.model_validate(raw) == item
    for changes in (
        {"subject_id": other.subject_id},
        {"finding_ids": (item.finding_ids[0], other.subject_id)},
    ):
        with pytest.raises(ValidationError, match="inconsistent assessment provenance"):
            RiskAssessment.model_validate(raw | changes)


def test_repeated_finding_is_counted_once_and_conflicts_abort(tmp_path, monkeypatch):
    path = tmp_path / "demo.jsonl"
    generate(path, 8)
    result = assess([path])
    source = engine.analyze(path)
    repeated = replace(source, findings=source.findings * 2)
    original = source.findings[0]
    conflicting = original.model_copy(update={"severity": "critical"})
    assert conflicting.finding_id == original.finding_id and conflicting != original
    cases = iter([repeated, replace(source, findings=(*source.findings, conflicting))])
    monkeypatch.setattr(engine, "analyze", lambda *a, **kw: next(cases))
    assert assess([path]) == result
    with pytest.raises(IncompleteAnalysis, match="^conflicting_finding$"):
        assess([path])
