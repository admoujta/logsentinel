import pytest
from pydantic import ValidationError

from logsentinel.detection.models import SecurityFinding

DATA = dict(
    rule_id="LS-001",
    title="Repeated failures",
    description="Review authentication",
    severity="medium",
    first_observed="2026-01-01T00:00:00Z",
    last_observed="2026-01-01T00:01:00Z",
    source_ips=["2001:db8::1"],
    usernames=["demo"],
    hosts=[],
    evidence_sha256="a" * 64,
    record_references=[2, 1],
    observed_count=5,
    threshold=5,
    window_seconds=60,
    explanation="Five failed logins",
    mitre=["T1110"],
    recommendations=["Review"],
    limitations=["Shared accounts"],
)


def test_frozen_deterministic_trigger():
    finding = SecurityFinding(**DATA)
    assert finding.record_references == (2, 1)
    assert finding.finding_id == SecurityFinding(**(DATA | {"record_references": [1]})).finding_id
    assert (
        finding.finding_id != SecurityFinding(**(DATA | {"evidence_sha256": "b" * 64})).finding_id
    )
    with pytest.raises(ValidationError):
        finding.severity = "low"


@pytest.mark.parametrize(
    "change",
    [
        {"first_observed": "2027-01-01T00:00:00Z"},
        {"last_observed": "2026-01-01T00:01:00"},
        {"record_references": [1, 1]},
        {"evidence_sha256": "demo"},
        {"observed_count": 4},
        {"source_ips": ["bad"]},
        {"record_references": []},
        {"threshold": 0},
    ],
)
def test_invalid_finding(change):
    with pytest.raises(ValidationError):
        SecurityFinding(**(DATA | change))
