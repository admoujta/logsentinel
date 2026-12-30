import hashlib
import json

import pytest

from logsentinel.detection.config import DetectionConfig
from logsentinel.detection.engine import analyze
from logsentinel.detection.windows import IncompleteAnalysis
from logsentinel.evidence import IngestionError


def login(second, **fields):
    return (
        dict(
            timestamp=f"2026-01-05T10:00:{second:02d}Z",
            action="login",
            outcome="failure",
            source_ip="192.0.2.42",
            host="demo",
            user="demo",
            record_number=999,
            source_id="claimed",
        )
        | fields
    )


def source(tmp_path, rows):
    path = tmp_path / "evaluation.jsonl"
    path.write_text("".join(json.dumps(row) + "\n" for row in rows))
    return path


def test_reordered_and_duplicate_provenance(tmp_path):
    path = source(tmp_path, [login(i) for i in [5, 3, 2, 2, 4, 1, 6]])
    cfg = DetectionConfig(max_references=3)
    result = analyze(path, config=cfg)
    assert result == analyze(path, config=cfg)
    assert result.duplicates == 1
    (finding,) = result.findings
    assert finding.record_references == (6, 3, 1)
    assert finding.evidence_sha256 == hashlib.sha256(path.read_bytes()).hexdigest()
    assert finding.first_observed.second == 1 and finding.last_observed.second == 5


@pytest.mark.parametrize(("success_first", "expected"), [(True, 0), (False, 1)])
def test_equal_times_physical_order(tmp_path, success_first, expected):
    entries = [login(3), login(3, outcome="success")]
    if success_first:
        entries.reverse()
    path = source(tmp_path, [login(1), login(2), *entries])
    assert len(analyze(path).findings) == expected


def test_duplicate_records_cannot_inflate_count(tmp_path):
    path = source(tmp_path, [login(1, record_number=i) for i in range(1, 10)])
    result = analyze(path)
    assert result.duplicates == 8 and not result.findings


def test_tunable_thresholds_and_severity(tmp_path):
    path = source(tmp_path, [login(i) for i in [0, 2, 4, 6, 8]])
    cfg = DetectionConfig.model_validate(
        {"LS-001": {"threshold": 2, "window_seconds": 10, "severity": "critical"}}
    )
    (finding,) = analyze(path, config=cfg).findings
    assert finding.severity == "critical" and finding.record_references == (1, 2)
    cfg = DetectionConfig.model_validate({"LS-001": {"enabled": False}})
    assert not analyze(path, config=cfg).findings


@pytest.mark.parametrize("limit", ["max_events", "max_groups", "max_findings"])
def test_exhaustion_cannot_publish(tmp_path, limit):
    path = source(tmp_path, [login(i) for i in range(1, 6)] + [login(6, outcome="success")])
    with pytest.raises(IncompleteAnalysis, match=limit):
        analyze(path, config=DetectionConfig(**{limit: 1}))


def test_high_cardinality(tmp_path):
    path = source(tmp_path, (login(1, source_ip=f"2001:db8::{i:x}") for i in range(1, 2001)))
    with pytest.raises(IncompleteAnalysis, match="max_groups"):
        analyze(path, config=DetectionConfig(max_groups=128))


def test_rejections_are_explicit(tmp_path):
    path = source(tmp_path, [login(i) for i in range(5)] + [{}])
    with pytest.raises(IncompleteAnalysis, match="rejected_records") as exc:
        analyze(path)
    assert (exc.value.accepted, exc.value.rejected) == (5, 1)


@pytest.mark.parametrize("failure", ["change", "interrupt", "partial"])
def test_replay_failure_never_reaches_rules(tmp_path, monkeypatch, failure):
    import logsentinel.detection.engine as engine

    path = source(tmp_path, [login(i) for i in range(7)])
    actual = engine.ingest

    def inject(path, *, on_event, **kwargs):
        def callback(n, event):
            if n == 6:
                if failure == "change":
                    path.write_bytes(b"changed")
                elif failure == "interrupt":
                    raise IngestionError("interrupted")
                else:
                    return
            on_event(n, event)

        return actual(path, on_event=callback, **kwargs)

    monkeypatch.setattr(engine, "ingest", inject)
    monkeypatch.setattr(engine, "Detector", lambda *_: pytest.fail("unverified delivery"))
    expected = IncompleteAnalysis if failure == "partial" else IngestionError
    with pytest.raises(expected):
        analyze(path)


def test_timezone_range_fails_closed(tmp_path):
    path = source(tmp_path, [login(1, outcome="success", timestamp="9999-12-31T23:59:59Z")])
    with pytest.raises(IncompleteAnalysis, match="local_time_range"):
        analyze(path, config=DetectionConfig.model_validate({"LS-004": {"timezone": "Asia/Tokyo"}}))
