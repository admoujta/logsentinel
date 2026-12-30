import pytest
from pydantic import ValidationError

from logsentinel.correlation.models import Link, SecurityIncident

from .fixtures import finding


def test_incident_contract():
    first, last = finding(), finding("LS-003", 5, digest="b")
    link = Link(
        left=first.finding_id,
        right=last.finding_id,
        strategies=("LC-005",),
        reason="Authentication sequence",
    )
    item = SecurityIncident(timeline=(first, last), links=(link,))
    assert item.incident_id == SecurityIncident(timeline=(first, last), links=(link,)).incident_id
    assert item.first_observed == first.first_observed and item.last_observed == last.last_observed
    assert item.rule_ids == ("LS-001", "LS-003")
    assert item.hosts == ("lab",) and item.usernames == ("demo",)
    assert item.source_ips == ("192.0.2.7",)
    assert item.mitre == ("T1110",) and item.recommendations == ("Review session",)
    assert "Maintenance" in item.limitations
    assert item.evidence_digests == ("a" * 64, "b" * 64)
    assert [(r.sha256, r.ordinal) for r in item.references] == [("a" * 64, 1), ("b" * 64, 1)]
    with pytest.raises(ValidationError):
        item.title = "changed"
    with pytest.raises(ValidationError):
        item.references[0].ordinal = 0
    for members in [(first,), (last, first), (first, first), (first, last, finding("LS-004", 6))]:
        with pytest.raises(ValidationError):
            SecurityIncident(timeline=members, links=(link,))
    with pytest.raises(ValidationError):
        SecurityIncident(timeline=(first, last), links=(link, link))
