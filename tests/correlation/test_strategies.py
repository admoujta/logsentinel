from datetime import timedelta
from itertools import permutations

import pytest

from logsentinel.correlation.config import CorrelationConfig
from logsentinel.correlation.strategies import _group
from logsentinel.detection.windows import IncompleteAnalysis

from .fixtures import finding


def group(*items, **options):
    return _group(items, CorrelationConfig(**options))


A = finding()
B = finding(
    "LS-003", 5, 2, first_observed=A.first_observed, observed_count=2, record_references=[1, 2]
)
C = finding("LS-004", 5, 2)


def test_three_way_explanations_and_order():
    expected = group(A, B, C)
    for items in permutations([A, B, C, A]):
        assert group(*items) == expected
    assert expected.comparisons == 3 and not expected.uncorrelated_ids
    (incident,) = expected.incidents
    assert incident.timeline == (A, B, C)
    assert len(incident.links) == 3 and len(incident.references) == 2
    assert incident.links[0].strategies == ("LC-001", "LC-002", "LC-003", "LC-004", "LC-005")
    assert "same successful record" in incident.links[-1].reason
    assert group(B, C).incidents[0].incident_id != incident.incident_id


@pytest.mark.parametrize(
    "fields",
    [
        {"usernames": []},
        {"hosts": []},
        {"source_ips": []},
        {"hosts": ["elsewhere"]},
        {"usernames": ["domain/demo"]},
        {"usernames": ["demo", "second"]},
        {"source_ips": ["192.0.2.8"]},
        {"rule_id": "LS-002"},
        {"rule_id": "LS-006"},
    ],
)
def test_context_guards(fields):
    other = finding(**fields)
    assert not group(other, C).incidents


def test_policy_switches_and_equal_time():
    remote = finding("LS-004", 5, 1, "b", source_ips=["192.0.2.8"])
    assert not group(A, remote).incidents
    (link,) = group(A, remote, required_context="user_host").incidents[0].links
    assert "LC-006" in link.strategies and "LC-002" not in link.strategies
    assert not group(
        A,
        remote,
        required_context="user_host",
        enabled_strategies=("LC-001", "LC-003", "LC-004", "LC-005"),
    ).incidents
    assert not group(A, B, C, enabled_strategies=()).incidents
    assert not group(A, finding("LS-004", digest="b")).incidents
    assert not group(finding(ordinal=3), finding("LS-004", ordinal=2)).incidents
    assert "Physical order" in group(A, finding("LS-004", ordinal=2)).incidents[0].links[0].reason
    assert not group(B, finding("LS-004", 5, 3)).incidents


def test_inclusive_bounds_and_no_chains():
    edge = finding("LS-004", 300, 2)
    assert group(A, edge).incidents
    assert not group(A, edge, window_seconds=299).incidents
    early = finding(first_observed=A.first_observed - timedelta(seconds=1))
    assert not group(early, edge, max_duration_seconds=300).incidents
    assert not group(B, C, max_duration_seconds=4).incidents
    later = finding("LS-004", 301, 3)
    assert group(A, edge, later).uncorrelated_ids == (later.finding_id,)
    assert group(A, finding(second=3, ordinal=4), edge).uncorrelated_ids == (A.finding_id,)


def test_ssh_requires_account_corroboration_and_skips_ambiguous_candidates():
    ssh = finding("LS-005")
    assert group(ssh, B, C).incidents[0].timeline == (ssh, B, C)
    assert not group(ssh, C).incidents
    assert not group(finding("LS-005", observed_count=2), B).incidents
    assert not group(A, finding("LS-003", 5, 3)).incidents
    assert group(A, finding("LS-005", 1, 3), C).uncorrelated_ids == (
        finding("LS-005", 1, 3).finding_id,
    )


@pytest.mark.parametrize(
    "limit,amount",
    [
        ("max_findings_per_incident", 2),
        ("max_evidence_references", 1),
        ("max_candidate_comparisons", 2),
        ("max_total_findings", 2),
        ("max_incidents", 1),
    ],
)
def test_no_partial_groups(limit, amount):
    with pytest.raises(IncompleteAnalysis, match=limit):
        group(A, B, C, finding("LS-003", 10, 4), finding("LS-004", 10, 4), **{limit: amount})


def test_duplicate_conflict_and_adversarial_bucket():
    with pytest.raises(IncompleteAnalysis, match="conflicting_finding"):
        group(A, finding(hosts=["other"]))
    with pytest.raises(IncompleteAnalysis, match="max_candidate_comparisons"):
        group(
            *(finding("LS-005", ordinal=i) for i in range(1, 101)), C, max_candidate_comparisons=99
        )


def test_distinct_accounts_and_one_gateway_are_indexed_separately():
    bursts = [finding(ordinal=n, usernames=[f"demo-{n}"]) for n in range(1, 2001)]
    success = finding("LS-004", 1, 2001, usernames=["demo-1"])
    result = group(*bursts, success, max_candidate_comparisons=1)
    assert result.comparisons == 1 and len(result.uncorrelated_ids) == 1999
    assert result.incidents[0].timeline == (bursts[0], success)
