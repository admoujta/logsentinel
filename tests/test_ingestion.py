import hashlib
import json
from dataclasses import asdict

import pytest

from logsentinel.evidence import IngestionError, Limits
from logsentinel.ingestion import MAX_EXAMPLES, ingest
from logsentinel.parsers import Format

TIME = "2026-01-01T02:00:00+02:00"
ROW = json.dumps({"timestamp": TIME, "action": "login"})
SSH = f"{TIME} demo sshd[8]: Accepted publickey for demo from 192.0.2.3 port 44 ssh2"
FW = f"{TIME} demo firewall ALLOW SRC=192.0.2.4"


@pytest.mark.parametrize(
    ("name", "data", "action"),
    [
        ("test.csv", f"timestamp,action\r\ninvalid\r\n{TIME},login", "login"),
        ("test.json", f"[null, {ROW}]", "login"),
        ("test.jsonl", f"\n{ROW}\n", "login"),
        ("test.ndjson", f"[]\n{ROW}", "login"),
        ("auth.log", f"bad\n{SSH}", "ssh_publickey"),
        ("test.firewall", f"oops\n{FW}", "firewall_allow"),
    ],
)
def test_pipeline(tmp_path, name, data, action):
    path = tmp_path / name
    path.write_bytes(data.encode())
    found = []
    summary = ingest(path, on_event=lambda n, event: found.append((n, event)))
    assert summary.sha256 == hashlib.sha256(data.encode()).hexdigest()
    assert (summary.accepted, summary.rejected) == (1, 1)
    assert summary.examples[0].ordinal == 1
    ((ordinal, event),) = found
    assert ordinal == event.record_number == 2
    assert event.source_id == "sha256:" + summary.sha256
    assert event.timestamp.isoformat() == "2026-01-01T00:00:00+00:00"
    assert event.action == action
    if action == "ssh_publickey":
        assert summary.skipped_fields == {"port": 1, "protocol": 1, "pid": 1}
    assert path.read_bytes() == data.encode()


@pytest.mark.parametrize(
    ("name", "data"),
    [
        ("test.json", "[]"),
        ("test.csv", "timestamp,action\n"),
        ("test.csv", ""),
        ("test.ndjson", ""),
    ],
)
def test_empty(tmp_path, name, data):
    path = tmp_path / name
    path.write_text(data)
    with pytest.raises(IngestionError, match="empty_source"):
        ingest(path)


def test_malformed_and_oversize(tmp_path):
    path = tmp_path / "source"
    path.write_bytes(b"X" * 200000 + b"\n\xff\n" + ROW.encode())
    result = ingest(path, fmt=Format.JSONL, limits=Limits(record_bytes=len(ROW)))
    assert result.accepted == 1
    assert result.reasons == {"record_too_large": 1, "invalid_utf8": 1}


def test_inert_payload_and_bounded_diagnostics(tmp_path):
    path = tmp_path / "demo.jsonl"
    payload = "$(touch NEVER_EXECUTE) <script>demo</script>"
    obj = {"action": payload, "timestamp": TIME}
    path.write_text((json.dumps(dict(obj, outcome=payload)) + "\n") * 100 + json.dumps(obj))
    seen = []
    result = ingest(path, on_event=lambda n, event: seen.append(event.action))
    assert seen == [payload]
    assert len(result.examples) == MAX_EXAMPLES
    assert result.reasons == {"invalid_outcome": 100}
    assert payload not in json.dumps(asdict(result))


def test_mutation_during_delivery(tmp_path):
    path = tmp_path / "demo.jsonl"
    path.write_text(ROW)
    with pytest.raises(IngestionError, match="source_changed"):
        ingest(path, on_event=lambda n, event: path.write_text("changed"))


def test_explicit_and_physical_provenance(tmp_path):
    path = tmp_path / "demo.json"
    path.write_text(json.dumps(dict(json.loads(ROW), source_id="demo", record_number=9)))
    seen = []
    ingest(path, on_event=lambda n, event: seen.append((n, event.source_id, event.record_number)))
    assert seen == [(1, "demo", 9)]


def test_recover_from_deep_jsonl_and_preserve_ordinal(tmp_path):
    path = tmp_path / "test.ndjson"
    path.write_text('{"x":' + "[" * 2000 + "0" + "]" * 2000 + "}\n" + ROW)
    seen = []
    summary = ingest(path, on_event=lambda n, event: seen.append(n))
    assert summary.reasons == {"json_depth_limit": 1}
    assert seen == [2]
