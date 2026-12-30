from datetime import UTC, datetime, timedelta

import pytest

from logsentinel.detection.config import DetectionConfig
from logsentinel.detection.rules import Detector
from logsentinel.detection.windows import Observation
from logsentinel.events import SecurityEvent

START = datetime(2026, 1, 5, 12, tzinfo=UTC)
IP = "2001:db8::2"


def row(n, *, seconds=None, action="login", user="alice", ip=IP, host="demo", outcome="failure"):
    return Observation.capture(
        n,
        SecurityEvent(
            source_id="untrusted",
            record_number=88,
            timestamp=START + timedelta(seconds=n if seconds is None else seconds),
            action=action,
            user=user,
            source_ip=ip,
            host=host,
            outcome=outcome,
        ),
    )


def detect(items, **settings):
    detector = Detector(DetectionConfig.model_validate(settings), "a" * 64)
    for item in items:
        detector.process(item)
    return detector.findings


@pytest.mark.parametrize(
    ("action", "rule", "threshold"),
    [
        ("login", "LS-001", 5),
        ("ssh_password", "LS-005", 5),
        ("ssh_publickey", "LS-005", 5),
        ("firewall_deny", "LS-006", 20),
    ],
)
def test_boundary_and_no_alert_flood(action, rule, threshold):
    rows = [
        row(i, action=action, outcome="unknown" if rule == "LS-006" else "failure")
        for i in range(1, threshold + 3)
    ]
    assert not detect(rows[: threshold - 1])
    (finding,) = detect(rows, max_references=2)
    assert finding.rule_id == rule
    assert finding.record_references == (1, threshold)
    assert finding.observed_count == finding.threshold == threshold
    assert finding.source_ips[0].compressed == IP


def test_spray_counts_distinct_accounts_and_all_attempts():
    rows = [row(i, user=u) for i, u in enumerate(["a", "b", "c", "a", "d", "e", "f"], 1)]
    assert not detect(rows[:5])
    (finding,) = detect(rows)
    assert finding.rule_id == "LS-002"
    assert finding.usernames == tuple("abcde")
    assert finding.observed_count == 6 and finding.threshold == 5
    assert finding.mitre == ("T1110.003",)


def test_ssh_specific_override():
    rows = [row(i, action="ssh_password") for i in range(1, 6)]
    assert [f.rule_id for f in detect(rows, **{"LS-005": {"enabled": False}})] == ["LS-001"]


@pytest.mark.parametrize(
    "change",
    [{"ip": None}, {"action": "firewall_allow"}, {"action": "logout"}, {"outcome": "unknown"}],
)
def test_ignored(change):
    assert not detect([row(i, **change) for i in range(1, 30)])


def test_spray_window_inclusive_and_partitioned():
    rows = [row(i, user=str(i)) for i in range(1, 5)]
    assert not detect([*rows, row(5, user="e", seconds=302)])
    assert not detect([*rows, row(5, user="e", ip="192.0.2.9")])
    assert not detect([*rows, row(5, user=None)])
    assert detect([*rows, row(5, user="e", seconds=301)])[0].rule_id == "LS-002"


@pytest.mark.parametrize(
    "change",
    [
        {"host": "elsewhere"},
        {"ip": "192.0.2.1"},
        {"user": "bob"},
        {"host": None},
        {"user": None},
        {"seconds": 302},
        {"outcome": "unknown"},
    ],
)
def test_success_requires_exact_context(change):
    items = [row(i) for i in range(1, 4)]
    items.append(row(4, **({"outcome": "success"} | change)))
    assert not detect(items)


def test_success_consumes_failures_once():
    items = [row(i) for i in range(1, 4)]
    items.extend(row(i, seconds=301, outcome="success") for i in (4, 5))
    (finding,) = detect(items)
    assert finding.rule_id == "LS-003" and finding.observed_count == 4
    assert finding.record_references == (1, 2, 3, 4)
    assert "hypothesis" in finding.limitations[0]


def test_success_resets_even_below_threshold():
    assert not detect(
        [row(i, outcome="success" if i % 3 == 0 else "failure") for i in range(1, 7)],
        **{"LS-001": {"enabled": False}},
    )


@pytest.mark.parametrize(
    ("hours", "when", "outside"),
    [
        ({}, "2026-01-05T08:00:00Z", False),
        ({}, "2026-01-05T18:00:00Z", True),
        ({}, "2026-01-10T12:00:00Z", True),
        ({"weekends_working": True}, "2026-01-10T12:00:00Z", False),
        ({"timezone": "America/New_York"}, "2026-07-06T12:00:00Z", False),
        ({"timezone": "America/New_York"}, "2026-01-05T12:00:00Z", True),
        ({"start": "22:00", "end": "06:00"}, "2026-01-10T05:59:59Z", False),
        ({"start": "22:00", "end": "06:00"}, "2026-01-10T06:00:00Z", True),
        ({"start": "22:00", "end": "06:00"}, "2026-01-12T02:00:00Z", True),
        ({"start": "22:00", "end": "06:00"}, "2026-01-12T22:00:00Z", False),
    ],
)
def test_schedule(hours, when, outside):
    offset = (datetime.fromisoformat(when) - START).total_seconds()
    findings = detect([row(1, seconds=offset, outcome="success", ip=None)], **{"LS-004": hours})
    assert [f.rule_id for f in findings] == (["LS-004"] if outside else [])
