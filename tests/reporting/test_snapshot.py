import pytest

from logsentinel.reporting.models import ReportError, Request
from logsentinel.reporting.snapshots import snapshot
from logsentinel.storage.connection import connect


def test_scoped(sample):
    db, req, path = sample
    s = snapshot(db, req)
    assert s.run["events"] == 8 and s.run["findings"] == 3 and not s.omitted
    assert "locator" not in s.sources[0] and "Privé" not in s.title
    assert s.sources[0]["verification"] == "stored only"
    fresh = req.model_copy(update={"verify_evidence": True})
    assert snapshot(db, fresh).sources[0]["verification"] == "matched at read"
    path.write_bytes(b"changed")
    assert snapshot(db, fresh).sources[0]["verification"] == "digest mismatch"
    path.unlink()
    assert "unavailable" in snapshot(db, fresh).sources[0]["verification"]
    with pytest.raises(ValueError):
        Request(**{**req.model_dump(), "profile": "detailed"})
    for field in ("case_id", "run_id"):
        with pytest.raises(ReportError):
            snapshot(db, req.model_copy(update={field: "0" * 32}))
    with connect(db) as conn:
        conn.execute("UPDATE runs SET status='FAILED'")
    with pytest.raises(ReportError):
        snapshot(db, req)


@pytest.mark.parametrize(
    "sql",
    [
        "UPDATE runs SET events=0",
        "UPDATE runs SET kind='ml'",
        "UPDATE runs SET incidents=12",
    ],
)
def test_inconsistent_snapshot(sample, sql):
    path, req, _ = sample
    with connect(path) as db:
        db.execute(sql)
    with pytest.raises(ReportError):
        snapshot(path, req)


def test_snapshot_budget(sample, monkeypatch):
    from logsentinel.reporting import snapshots

    db, req, _ = sample
    monkeypatch.setattr(snapshots, "SNAPSHOT_LIMIT", 1000)
    with pytest.raises(ReportError, match="snapshot_limit"):
        snapshot(db, req)
