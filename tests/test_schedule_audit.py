from datetime import UTC
from zoneinfo import ZoneInfoNotFoundError

import pytest
from pydantic import ValidationError

from logsentinel.detection import config
from logsentinel.detection.rules import Detector
from logsentinel.detection.windows import Observation
from logsentinel.events import SecurityEvent


def test_utc_without_system_database(monkeypatch):
    def unavailable(key):
        raise ZoneInfoNotFoundError(key)

    monkeypatch.setattr(config, "ZoneInfo", unavailable)
    for enabled in (True, False):
        options = config.DetectionConfig.model_validate({"LS-004": {"enabled": enabled}})
        assert Detector(options, "a" * 64).zone is UTC
    with pytest.raises(ValidationError):
        config.Hours(timezone="America/New_York")


@pytest.mark.parametrize("name", ["localtime", "posixrules", "right/UTC", "posix/UTC", "../UTC"])
def test_unsupported_zone(name):
    with pytest.raises(ValidationError):
        config.Hours(timezone=name)


@pytest.mark.parametrize(
    ("instant", "expected"),
    [
        ("2026-03-08T06:59:59Z", False),
        ("2026-03-08T07:00:00Z", True),
        ("2026-11-01T05:30:00Z", False),
        ("2026-11-01T06:30:00Z", False),
        ("2026-11-01T07:00:00Z", True),
    ],
)
def test_dst_gap_and_both_folds(instant, expected):
    options = config.DetectionConfig.model_validate(
        {
            "LS-004": {
                "timezone": "America/New_York",
                "start": "01:30",
                "end": "02:00",
                "weekends_working": True,
            }
        }
    )
    detector = Detector(options, "a" * 64)
    event = SecurityEvent(
        source_id="demo", record_number=1, action="login", outcome="success", timestamp=instant
    )
    detector.process(Observation.capture(1, event))
    assert bool(detector.findings) is expected
