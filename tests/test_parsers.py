import json
from datetime import UTC, datetime
from pathlib import Path

import pytest

from logsentinel.evidence import IngestionError
from logsentinel.parsers import Format, RecordError, csv_header, parse_record

TIME = "2026-01-01T01:00:00+01:00"
SSH = f"{TIME} demo sshd[7]: Failed password for invalid user demo from 192.0.2.1 port 23 ssh2"
FW = f"{TIME} demo firewall DENY SRC=2001:db8::1"


@pytest.mark.parametrize("fmt", [Format.JSON, Format.JSONL])
def test_embedded_provenance(fmt):
    obj = {"source_id": "demo", "record_number": 24, "action": "login", "timestamp": TIME}
    result = parse_record(json.dumps(obj).encode(), fmt, "other", 2)
    assert (result.event.source_id, result.event.record_number) == ("demo", 24)
    assert result.event.timestamp == datetime(2026, 1, 1, tzinfo=UTC)


def test_csv():
    header = csv_header(b"timestamp,action,user,host,record_number")
    event = parse_record(f'{TIME},login,"demo,1",,3'.encode(), Format.CSV, "file", 1, header).event
    assert (event.user, event.host, event.record_number) == ("demo,1", None, 3)


@pytest.mark.parametrize(
    "header", [b"action", b"timestamp,action,action", b"timestamp,action,x", None]
)
def test_bad_header(header):
    with pytest.raises(IngestionError):
        csv_header(header)


def test_ssh():
    result = parse_record(SSH.encode(), Format.SSH, "file", 1)
    assert (result.event.action, result.event.outcome) == ("ssh_password", "failure")
    assert result.skipped == ("pid", "port", "protocol", "invalid_user_marker")


def test_firewall():
    event = parse_record(FW.encode(), Format.FIREWALL, "file", 2).event
    assert event.action == "firewall_deny"
    assert event.outcome == "unknown"
    assert str(event.source_ip) == "2001:db8::1"


@pytest.mark.parametrize(
    ("fmt", "raw", "code"),
    [
        (Format.JSONL, b'{"x":1,"x":2}', "duplicate_key"),
        (Format.JSON, b'{"x":1}', "unknown_field"),
        (Format.JSON, b"[]", "expected_object"),
        (Format.JSON, b"{}", "invalid_timestamp"),
        (Format.JSON, b"{", "invalid_json"),
        (Format.SSH, SSH.replace("port 23", "port 99999").encode(), "invalid_ssh"),
        (Format.SSH, SSH.replace(TIME, "Dec 30 00:00:00").encode(), "invalid_ssh"),
        (Format.SSH, SSH.replace("192.0.2.1", "nope").encode(), "invalid_source_ip"),
        (Format.FIREWALL, FW.replace("DENY", "LOG").encode(), "invalid_firewall"),
        (Format.FIREWALL, FW.replace("+01:00", "").encode(), "invalid_timestamp"),
        (Format.CSV, b"bad", "csv_column_count"),
        (Format.CSV, b'"oops', "invalid_csv"),
        (Format.CSV, b"a,b,no", "invalid_record_number"),
    ],
)
def test_rejections(fmt, raw, code):
    with pytest.raises(RecordError, match=code):
        parse_record(raw, fmt, "file", 1, ("timestamp", "action", "record_number"))


def test_inference():
    assert Format.infer(Path("auth.log")) == Format.SSH
    assert Format.infer(Path("events.NDJSON")) == Format.JSONL
    with pytest.raises(IngestionError):
        Format.infer(Path("demo.log"))


@pytest.mark.parametrize(
    ("change", "code"),
    [
        ({"timestamp": "2026-01-01T00:00:00+00:99"}, "invalid_timestamp"),
        ({"timestamp": "2026-01-01T00:00:00.1234567Z"}, "invalid_timestamp"),
        ({"timestamp": "0001-01-01T00:00:00+01:00"}, "invalid_event"),
        ({"timestamp": "2026-01-01\n00:00:00Z"}, "invalid_timestamp"),
        ({"source_ip": "fe80::1%\n"}, "invalid_source_ip"),
        ({"source_ip": "fe80::1%eth0"}, "invalid_source_ip"),
        ({"action": "\ud800"}, "invalid_action"),
    ],
)
def test_untrusted_fields(change, code):
    fields = {"timestamp": TIME, "action": "login"} | change
    with pytest.raises(RecordError, match=code):
        parse_record(json.dumps(fields).encode(), Format.JSONL, "demo", 1)


def test_jsonl_depth_before_recursive_decode(monkeypatch):
    def unexpected_decode(*args, **kwargs):
        pytest.fail("deep record reached JSON decoder")

    monkeypatch.setattr(json, "loads", unexpected_decode)
    raw = b'{"action":' + b"[" * 64 + b"0" + b"]" * 64 + b"}"
    with pytest.raises(RecordError, match="json_depth_limit"):
        parse_record(raw, Format.JSONL, "demo", 1)


def test_brackets_inside_label_do_not_count_toward_depth():
    raw = json.dumps({"timestamp": TIME, "action": "[" * 80}).encode()
    assert parse_record(raw, Format.JSONL, "demo", 1).event.action == "[" * 80


def test_unknown_format_never_defaults_to_firewall():
    with pytest.raises(IngestionError, match="unsupported_format"):
        parse_record(FW.encode(), "unsupported", "demo", 1)


@pytest.mark.parametrize("location", [(), ("untrusted-name",)])
def test_non_field_validation_error_stays_redacted(monkeypatch, location):
    from pydantic import ValidationError

    from logsentinel.events import SecurityEvent

    def reject(_fields):
        raise ValidationError.from_exception_data(
            "SecurityEvent", [{"type": "missing", "loc": location, "input": "private-value"}]
        )

    monkeypatch.setattr(SecurityEvent, "model_validate", reject)
    with pytest.raises(RecordError, match="^invalid_event$"):
        parse_record(FW.encode(), Format.FIREWALL, "demo", 1)


def test_normalized_event_revalidation_keeps_utc():
    from logsentinel.events import SecurityEvent

    event = parse_record(SSH.encode(), Format.SSH, "demo", 1).event
    fields = event.model_dump(mode="json")
    fields["timestamp"] = event.timestamp
    assert SecurityEvent.model_validate(fields) == event
