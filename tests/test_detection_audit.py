"""Compare incremental counts to simple rescans on small synthetic traces."""

import json
from datetime import UTC, datetime, timedelta
from random import Random

import pytest

from logsentinel.detection.config import DetectionConfig
from logsentinel.detection.engine import analyze
from logsentinel.detection.windows import IncompleteAnalysis


def write(tmp_path, trace, action):
    path = tmp_path / "audit.jsonl"
    base = datetime(2026, 6, 1, 12, tzinfo=UTC)
    with path.open("w") as out:
        for micros, user in trace:
            row = dict(
                action=action,
                timestamp=(base + timedelta(microseconds=micros)).isoformat(),
                source_ip="192.0.2.2",
                user=user,
                host="demo",
                outcome="failure",
                source_id="claimed",
                record_number=500,
            )
            out.write(json.dumps(row) + "\n")
    return path


@pytest.mark.parametrize(
    ("action", "rule"),
    [
        ("login", "LS-001"),
        ("login", "LS-002"),
        ("ssh_password", "LS-005"),
        ("firewall_deny", "LS-006"),
    ],
)
def test_independent_window_rescan(tmp_path, action, rule):
    rng = Random(37)
    trace = [(0, "a"), (1000000, "b"), (2000000, "c"), (2000001, "d")]
    for _ in range(200):
        time = trace[-1][0] + rng.choice((0, 1, 500000, 1000000, 2000001))
        trace.append((time, rng.choice("abcd")))
    if rule == "LS-001":
        trace = [(time, "a") for time, _ in trace]
    rng.shuffle(trace)
    path = write(tmp_path, trace, action)
    cfg = DetectionConfig.model_validate({rule: {"threshold": 3, "window_seconds": 2}})
    unique = {}
    for ordinal, row in enumerate(trace, 1):
        unique.setdefault(row, ordinal)
    ordered = sorted((time, n, user) for (time, user), n in unique.items())
    expected = []
    for index, (now, n, user) in enumerate(ordered):
        active = [u for t, _, u in ordered[:index] if now - t <= 2000000]
        if rule == "LS-002":
            crossing = len(set(active)) < 3 <= len(set(active + [user]))
        else:
            crossing = len(active) == 2
        if crossing:
            expected.append(n)
    actual = [
        f.record_references[-1] for f in analyze(path, config=cfg).findings if f.rule_id == rule
    ]
    assert actual == expected and len(actual) > 1


def test_same_trigger_different_rules_and_exact_caps(tmp_path):
    path = write(tmp_path, [(i, str(i)) for i in range(5)], "ssh_password")
    result = analyze(path, config=DetectionConfig(max_events=5, max_findings=2, max_references=1))
    assert {f.rule_id for f in result.findings} == {"LS-002", "LS-005"}
    assert len({f.finding_id for f in result.findings}) == 2
    assert all(f.record_references == (5,) for f in result.findings)
    other = analyze(path, config=DetectionConfig(max_references=100))
    assert [f.finding_id for f in result.findings] == [f.finding_id for f in other.findings]
    with pytest.raises(IncompleteAnalysis, match="max_findings"):
        analyze(path, config=DetectionConfig(max_findings=1))
