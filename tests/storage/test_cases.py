import json
from dataclasses import replace

import pytest
from pydantic import ValidationError

from logsentinel.investigations.models import Details
from logsentinel.investigations.service import Cases
from logsentinel.storage import repositories as repo
from logsentinel.storage.connection import StoreError, connect, status
from logsentinel.synthetic import generate


@pytest.fixture
def cases(tmp_path):
    p = tmp_path / "store.db"
    status(p, initialize=True)
    return Cases(p, "test.operator")


def test_case_lifecycle_and_safe_metadata(cases):
    text = "'; DROP TABLE cases; --"
    case = cases.create(Details(title=text))
    cid = case.case_id
    assert cases.show(cid) == case
    with pytest.raises(StoreError, match="not_found"):
        cases.show("0" * 32)
    with pytest.raises(ValidationError):
        cases.update(cid, status="CLOSED")
    changed = cases.update(cid, analyst="operator", description="review", priority="HIGH")
    assert (
        changed.title == text and changed.priority == "HIGH" and changed.modified >= case.modified
    )
    for bad in [" ", "x\u202ey", "\x1b[31m"]:
        with pytest.raises(ValidationError):
            Details(title=bad)
    with pytest.raises(ValidationError):
        Cases(cases.path, "x\n")
    with pytest.raises(StoreError, match="invalid_transition"):
        cases.transition(cid, "CLOSED")
    for state in ("IN_PROGRESS", "RESOLVED", "IN_PROGRESS", "RESOLVED", "CLOSED"):
        result = cases.transition(cid, state)
        assert result.status == state
    assert result.closed and result.closed_by == cases.actor
    with pytest.raises(StoreError, match="inactive"):
        cases.update(cid, title="overwrite")
    assert cases.transition(cid, "IN_PROGRESS").closed is None


def test_duplicate_and_cross_case(cases, tmp_path):
    a, b = (cases.create(Details(title=t)).case_id for t in ("first", "second"))
    p = tmp_path / "data.jsonl"
    generate(p, 520, 42)
    copy = tmp_path / "more.jsonl"
    original = p.read_bytes()
    copy.write_bytes(original)
    first = cases.import_source(a, p)
    assert cases.import_source(a, copy) == first | {"duplicate": True}
    assert cases.import_source(b, p) == first
    assert p.read_bytes() == copy.read_bytes() == original
    with connect(cases.path) as db:
        assert db.execute("SELECT count(*) FROM events").fetchone()[0] == 1040
        assert db.execute("SELECT count(*) FROM sources").fetchone()[0] == 2
        assert db.execute("SELECT count(*) FROM audit WHERE outcome='DUPLICATE'").fetchone()[0] == 1
    assert status(cases.path)["cases"] == 2


def test_provenance(cases, tmp_path):
    cid = cases.create(Details(title="x")).case_id
    p = tmp_path / "a.jsonl"
    p.write_text(
        json.dumps(
            dict(
                action="login",
                source_id="forged",
                record_number=999,
                timestamp="2026-03-02T03:00:00+03:00",
            )
        )
    )
    cases.import_source(cid, p)
    other = tmp_path / "a.json"
    other.write_bytes(p.read_bytes())
    with pytest.raises(StoreError, match="conflicting_import"):
        cases.import_source(cid, other)
    with connect(cases.path) as db:
        assert tuple(db.execute("SELECT ordinal,occurred FROM events").fetchone()) == (
            1,
            "2026-03-02T00:00:00.000000+00:00",
        )


@pytest.mark.parametrize("fault", ["rejected", "gap", "late", "interrupt", "mismatch", "memory"])
def test_import_rollback(cases, tmp_path, monkeypatch, fault):
    cid = cases.create(Details(title="x")).case_id
    p = tmp_path / "a.jsonl"
    generate(p, 530, 42)
    if fault == "rejected":
        with p.open("ab") as out:
            out.write(b"bad\n")
    ingest = repo.ingest

    def fail(path, *, on_event):
        result = ingest(path, on_event=lambda n, e: on_event(n + (fault == "gap"), e))
        if fault == "late":
            p.write_bytes(b"changed")
        if fault == "interrupt":
            raise KeyboardInterrupt
        if fault == "memory":
            raise MemoryError
        if fault == "mismatch":
            return replace(result, sha256="0" * 64)
        return result

    monkeypatch.setattr(repo, "ingest", fail)
    with pytest.raises(
        {"interrupt": KeyboardInterrupt, "memory": MemoryError}.get(fault, StoreError)
    ):
        cases.import_source(cid, p)
    with connect(cases.path) as db:
        assert db.execute("SELECT count(*) FROM events").fetchone()[0] == 0
        assert db.execute("SELECT count(*) FROM sources").fetchone()[0] == 0
        assert db.execute("SELECT outcome FROM audit ORDER BY entry DESC").fetchone()[0] == "FAILED"


def test_batch_and_case_limits(cases, tmp_path, monkeypatch):
    cid = cases.create(Details(title="limits")).case_id
    p = tmp_path / "over.jsonl"
    generate(p, repo.BATCH + 1, 42)
    with monkeypatch.context() as patch:
        patch.setattr(repo, "MAX_IMPORT_EVENTS", repo.BATCH)
        with pytest.raises(StoreError, match="max_events"):
            cases.import_source(cid, p)
    for i in range(33):
        p = tmp_path / f"file-{i}.jsonl"
        p.write_text(json.dumps(dict(action=f"event-{i}", timestamp="2026-01-01T00:00:00Z")))
        if i < 32:
            cases.import_source(cid, p)
    with pytest.raises(StoreError, match="case_capacity"):
        cases.import_source(cid, p)
    assert cases.export(cid)["events"] == 32
    assert cases.import_source(cid, tmp_path / "file-0.jsonl")["duplicate"]
