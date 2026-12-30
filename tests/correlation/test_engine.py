import hashlib
import json
from dataclasses import replace

import pytest

from logsentinel.correlation import engine
from logsentinel.correlation.config import CorrelationConfig
from logsentinel.correlation.engine import correlate
from logsentinel.detection import engine as detection
from logsentinel.detection.windows import IncompleteAnalysis
from logsentinel.evidence import IngestionError
from logsentinel.parsers import Format
from logsentinel.synthetic import generate


@pytest.fixture
def inputs(tmp_path):
    a, b = tmp_path / "a.jsonl", tmp_path / "b.jsonl"

    def row(n):
        return (
            json.dumps(
                dict(
                    timestamp=f"2026-01-01T01:00:0{n}Z",
                    host="lab",
                    source_ip="192.0.2.1",
                    action="login",
                    user="demo",
                    source_id="claimed",
                    record_number=900,
                    outcome="success" if n == 6 else "failure",
                )
            )
            + "\n"
        )

    a.write_text("".join(row(n) for n in (5, 2, 1, 4, 3)))
    b.write_text(row(6))
    return a, b


def test_provenance_and_copies(inputs, tmp_path):
    a, b = inputs
    before = [p.read_bytes() for p in inputs]
    copy = tmp_path / "copied.jsonl"
    copy.write_bytes(before[0])
    result = correlate([b, a, copy])
    assert result == correlate([a, a, b])
    assert result.events == 6 and result.total_findings == 2 and result.repeated_imports == 1
    assert result.incidents == correlate([a, b]).incidents
    (item,) = result.incidents
    first, second = (hashlib.sha256(data).hexdigest() for data in before)
    assert {(r.sha256, r.ordinal) for r in item.references} == (
        {(first, n) for n in range(1, 6)} | {(second, 1)}
    )
    assert item.timeline[0].record_references == (3, 2, 5, 4, 1)
    assert before == [p.read_bytes() for p in inputs]


@pytest.mark.parametrize("case", ["overwrite", "replace", "memory", "interrupt"])
def test_final_checks(inputs, monkeypatch, case):
    original = engine._group

    def fault(*args):
        private = original(*args)
        assert private.incidents
        path = inputs[0]
        if case == "overwrite":
            path.write_bytes(b"x" * path.stat().st_size)
        elif case == "replace":
            data = path.read_bytes()
            path.unlink()
            path.write_bytes(data)
        elif case == "memory":
            raise MemoryError
        else:
            raise KeyboardInterrupt
        return private

    monkeypatch.setattr(engine, "_group", fault)
    with pytest.raises(
        {"memory": IncompleteAnalysis, "interrupt": KeyboardInterrupt}.get(case, IngestionError)
    ):
        correlate(inputs)


@pytest.mark.parametrize("case", ["partial", "malformed", "different_digest", "conflicting_format"])
def test_abort_before_grouping(inputs, monkeypatch, case):
    a, b = inputs
    original = detection.ingest

    def fault(path, *, on_event, **kwargs):
        if path == b and case == "partial":
            return original(path, **kwargs)
        summary = original(path, on_event=on_event, **kwargs)
        if path == b and case == "different_digest":
            return replace(summary, sha256="0" * 64)
        return summary

    if case == "malformed":
        b.write_text("{}")
    if case == "conflicting_format":
        # A single JSON object is valid JSONL. Use a simulated inconsistent
        # format result to test the boundary irrespective of parser framing.
        a = b
        actual = engine.analyze
        results = iter([actual(b), replace(actual(b), format=Format.JSON)])
        monkeypatch.setattr(engine, "analyze", lambda *a, **kw: next(results))
    monkeypatch.setattr(detection, "ingest", fault)
    monkeypatch.setattr(engine, "_group", lambda *a: pytest.fail("partial analysis"))
    with pytest.raises((IncompleteAnalysis, IngestionError)):
        correlate([a, b])


@pytest.mark.parametrize(
    "options",
    [
        {"max_files": 1},
        {"max_total_events": 4},
        {"max_total_events": 5},
        {"max_total_bytes": 1},
        {"max_total_findings": 1},
    ],
)
def test_total_budget(inputs, options):
    with pytest.raises((IncompleteAnalysis, IngestionError)):
        correlate(inputs, config=CorrelationConfig(**options))


def test_duplicates_cost_work_and_zero_findings(tmp_path):
    path = tmp_path / "small.jsonl"
    generate(path, 8)
    with pytest.raises(IncompleteAnalysis, match="max_events"):
        correlate([path, path], config=CorrelationConfig(max_total_events=15))
    with pytest.raises(IncompleteAnalysis, match="input_count"):
        correlate([])
    other = tmp_path / "empty.firewall"
    generate(other, 1)
    assert correlate([other]).total_findings == 0


@pytest.mark.parametrize("defect", ["digest", "ordinal", "rejections"])
def test_analysis_boundary(inputs, monkeypatch, defect):
    actual = engine.analyze

    def inject(path, **kwargs):
        result = actual(path, **kwargs)
        if path != inputs[1]:
            return result
        if defect == "rejections":
            return replace(result, rejected=1)
        fields = (
            {"evidence_sha256": "f" * 64}
            if defect == "digest"
            else {"record_references": (result.accepted + 1,)}
        )
        return replace(result, findings=(result.findings[0].model_copy(update=fields),))

    monkeypatch.setattr(engine, "analyze", inject)
    with pytest.raises(IncompleteAnalysis, match="invalid_provenance|incomplete_source"):
        correlate(inputs)


def test_input_iterable_has_bounded_lookahead(inputs):
    def paths():
        yield from inputs
        pytest.fail("read beyond the first excess path")

    with pytest.raises(IncompleteAnalysis, match="input_count"):
        correlate(paths(), config=CorrelationConfig(max_files=1))
