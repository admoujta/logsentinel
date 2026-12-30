import pytest
from pydantic import ValidationError

from logsentinel.events import SecurityEvent

SAMPLE = {
    "source_id": "demo",
    "record_number": 1,
    "timestamp": "2026-01-01T01:00:00+01:00",
    "action": "login",
    "source_ip": "192.0.2.1",
}


def test_normalization():
    event = SecurityEvent.model_validate(SAMPLE)
    assert event.timestamp.isoformat() == "2026-01-01T00:00:00+00:00"
    assert event.outcome == "unknown"
    assert SecurityEvent.model_validate_json(event.model_dump_json()) == event


@pytest.mark.parametrize(
    "change",
    [
        {"timestamp": "2026-01-01T00:00:00"},
        {"timestamp": 123},
        {"record_number": 0},
        {"record_number": True},
        {"source_id": " "},
        {"user": "demo\nadmin"},
        {"action": "a" * 257},
        {"source_ip": "invalid"},
        {"source_ip": 1},
        {"outcome": "suspicious"},
        {"schema_version": "2"},
        {"raw": "synthetic"},
    ],
)
def test_invalid_event(change):
    with pytest.raises(ValidationError):
        SecurityEvent.model_validate(SAMPLE | change)
