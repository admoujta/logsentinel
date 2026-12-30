from datetime import UTC, datetime, timedelta

import pytest

from logsentinel.detection.config import WindowRule
from logsentinel.detection.windows import IncompleteAnalysis, Observation, Windows
from logsentinel.events import SecurityEvent

RULE = WindowRule(threshold=2, window_seconds=60)
START = datetime(2026, 1, 1, tzinfo=UTC)


def item(second, user="demo"):
    event = SecurityEvent(
        source_id="demo",
        record_number=1,
        timestamp=START + timedelta(seconds=second),
        action="login",
        user=user,
    )
    return Observation.capture(second + 1, event)


def test_inclusive_and_rearm():
    windows = Windows(1)
    for sec, expected in [(0, False), (60, True), (60, False), (121, False), (122, True)]:
        row = item(sec)
        windows.advance(row.timestamp)
        _, crossed = windows.record("LS-001", RULE, ("a",), row)
        assert crossed is expected
    with pytest.raises(IncompleteAnalysis, match="max_groups"):
        windows.record("LS-005", RULE, ("b",), row)
    windows.advance(START + timedelta(seconds=183))
    assert not windows.groups


def test_latest_distinct_expiry_and_sampling():
    windows = Windows(1)
    for sec, user, cross in [
        (0, "a", False),
        (50, "a", False),
        (61, "b", True),
        (62, "b", False),
        (111, "c", True),
    ]:
        row = item(sec, user)
        windows.advance(row.timestamp)
        group, flag = windows.record("LS-002", RULE, ("ip",), row)
        assert flag == cross
    assert [x.user for x in group.sample(row, 10)] == ["b", "c"]
    assert group.sample(row, 1) == (row,)


def test_consumed_history_cannot_expire_new_group():
    windows = Windows(1)
    windows.record("LS-003", RULE, ("ip",), item(0))
    windows.consume(("ip",))
    windows.record("LS-003", RULE, ("ip",), item(60))
    windows.advance(START + timedelta(seconds=61))
    assert len(windows.consume(("ip",)).records) == 1


def test_no_embedded_provenance_in_staging():
    observed = item(1)
    assert observed.ordinal == 2
    assert not hasattr(observed, "source_id") and not hasattr(observed, "record_number")


def test_distinct_bucket_requires_account():
    with pytest.raises(ValueError, match="account"):
        Windows(1).record("LS-002", RULE, ("demo",), item(0, None))
