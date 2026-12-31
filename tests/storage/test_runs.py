import json
import sqlite3
from dataclasses import replace

import pytest
from benchmarks.ml_data import write

from logsentinel.correlation.config import CorrelationConfig
from logsentinel.correlation.engine import correlate
from logsentinel.detection.engine import analyze
from logsentinel.investigations.models import Details
from logsentinel.investigations.service import Cases
from logsentinel.ml import hybrid
from logsentinel.ml.config import MLConfig
from logsentinel.risk.config import RiskConfig
from logsentinel.risk.engine import assess
from logsentinel.storage import results
from logsentinel.storage.connection import StoreError, backup, connect, status
from logsentinel.synthetic import generate


@pytest.fixture
def sample(tmp_path):
    db = tmp_path / "cases.db"
    status(db, initialize=True)
    cases = Cases(db)
    cid = cases.create(Details(title="trial")).case_id
    p = tmp_path / "case.jsonl"
    generate(p, 8, 42)
    cases.import_source(cid, p)
    return cases, cid, p


def test_results_match_and_scope(sample, tmp_path):
    cases, cid, p = sample
    second = cases.create(Details(title="another")).case_id
    cases.import_source(second, p)
    one = cases.analyze(cid)
    two = cases.analyze(cid, RiskConfig(frequency_saturation=9))
    three = cases.analyze(second)
    assert one["events"] == 8 and one["findings"] == 3 and one["incidents"] == 1
    assert one["run_id"] != two["run_id"]
    original = assess([p])
    findings = analyze(p).findings
    target = tmp_path / "safe.db"
    backup(cases.path, target)
    with connect(target) as db:
        assert db.execute("SELECT count(DISTINCT config_id) FROM runs").fetchone()[0] == 2
        for table, items in [
            ("assessments", original.assessments),
            ("findings", findings),
            ("incidents", correlate([p]).incidents),
        ]:
            actual = db.execute(
                f"SELECT payload FROM {table} WHERE case_id=? AND run_id=?", (cid, one["run_id"])
            )
            assert sorted(row[0] for row in actual) == sorted(i.model_dump_json() for i in items)
        assert db.execute(
            "SELECT count(*) FROM finding_refs WHERE case_id=? AND run_id=?", (cid, one["run_id"])
        ).fetchone()[0] == sum(len(f.record_references) for f in findings)
        with pytest.raises(sqlite3.IntegrityError):
            db.execute(
                "INSERT INTO run_sources VALUES(?,?,?)",
                (cid, three["run_id"], findings[0].evidence_sha256),
            )
        assert not db.execute("PRAGMA foreign_key_check").fetchall()


@pytest.mark.parametrize("failure", ["late", "replace", "interrupt", "full"])
def test_late_failure_preserves_completed_case(sample, monkeypatch, failure, tmp_path):
    cases, cid, p = sample
    first = cases.analyze(cid)
    persist = results.persist

    def fail(*args):
        info = persist(*args)
        if failure == "interrupt":
            raise KeyboardInterrupt
        if failure == "full":
            raise sqlite3.OperationalError("disk full")
        if failure == "replace":
            copy = tmp_path / "replacement"
            copy.write_bytes(p.read_bytes())
            copy.replace(p)
        else:
            p.write_bytes(b"changed")
        return info

    monkeypatch.setattr(results, "persist", fail)
    with pytest.raises(KeyboardInterrupt if failure == "interrupt" else StoreError):
        cases.analyze(cid)
    with connect(cases.path) as db:
        assert sorted(row[0] for row in db.execute("SELECT status FROM runs")) == [
            "COMPLETE",
            "FAILED",
        ]
        assert {row[0] for row in db.execute("SELECT run_id FROM findings")} == {first["run_id"]}
        assert db.execute("SELECT count(*) FROM run_sources").fetchone()[0] == 1
        assert db.execute("SELECT count(*) FROM audit WHERE outcome='FAILED'").fetchone()[0] == 1


def test_resource_and_provenance_checks(sample):
    cases, cid, path = sample
    empty = cases.create(Details(title="empty")).case_id
    with pytest.raises(StoreError, match="input_count"):
        cases.analyze(empty)
    with pytest.raises(StoreError, match="total_workload"):
        cases.analyze(cid, RiskConfig(correlation=CorrelationConfig(max_total_events=1)))
    with pytest.raises(StoreError, match="max_files"):
        cases.analyze_ml(cid, (path,), config=MLConfig(max_files=1))
    with pytest.raises(StoreError, match="total_workload"):
        cases.analyze_ml(cid, (path,), config=MLConfig(max_bytes=path.stat().st_size))
    with connect(cases.path) as db:
        db.execute("UPDATE sources SET accepted=9")
    with pytest.raises(StoreError, match="source_changed"):
        cases.analyze(cid)
    path.write_bytes(b"changed")
    with pytest.raises(StoreError, match="source_changed"):
        cases.analyze(cid)


def test_ml_provenance_and_mismatch(tmp_path, monkeypatch):
    pytest.importorskip("sklearn")
    p = tmp_path / "test.db"
    status(p, initialize=True)
    cases = Cases(p)
    cid = cases.create(Details(title="experiment")).case_id
    a, b, c = paths = [tmp_path / f"{i}.jsonl" for i in range(3)]
    for path, role in zip(paths, ["training", "calibration", "development"], strict=True):
        write(path, role)
    cases.import_source(cid, c)
    config = MLConfig(trees=10)
    data = hybrid.analyze([a], [c], calibration=[b], config=config)
    run = cases.analyze_ml(cid, (a,), (b,), config)
    flags = [w for w in data.windows if w.anomaly_id]
    assert len(flags) == run["anomalies"] > 0
    with connect(p) as db:
        assert json.loads(
            db.execute("SELECT payload FROM models").fetchone()[0]
        ) == data.model.model_dump(mode="json")
        assert sorted(w.model_dump_json() for w in flags) == sorted(
            r[0] for r in db.execute("SELECT payload FROM anomalies")
        )
        assert db.execute("SELECT count(*) FROM corroborations").fetchone()[0] == sum(
            len(w.finding_ids) for w in flags
        )
    monkeypatch.setattr(hybrid, "analyze", lambda *a, **kw: replace(data, findings=()))
    with pytest.raises(StoreError, match="analysis_mismatch"):
        cases.analyze_ml(cid, (a,), (b,), config)
    monkeypatch.setattr(hybrid, "analyze", lambda *a, **kw: data)
    with pytest.raises(StoreError, match="history_changed"):
        cases.analyze_ml(cid, (b,), (a,), config)


@pytest.mark.parametrize("action", ["import", "analyze"])
def test_late_change_during_success_audit(sample, monkeypatch, action):
    from logsentinel.storage import repositories

    cases, cid, path = sample
    if action == "import":
        path = path.with_name("second.jsonl")
        generate(path, 16, 42)
    original = repositories.audit

    def change(*args, **kwargs):
        original(*args, **kwargs)
        path.write_bytes(b"changed")

    with monkeypatch.context() as patch:
        patch.setattr(repositories, "audit", change)
        with pytest.raises(StoreError, match="source_changed"):
            cases.import_source(cid, path) if action == "import" else cases.analyze(cid)
    summary = cases.export(cid)
    assert summary["events"] == 8 and summary["latest_complete_run"] is None


def test_sqlite_growth_limit_after_staging(sample, monkeypatch):
    cases, cid, _ = sample
    first = cases.analyze(cid)
    original = results.persist
    errors = []

    def constrained(db, *args):
        original(db, *args)
        pages = db.execute("PRAGMA page_count").fetchone()[0]
        db.execute(f"PRAGMA max_page_count={pages}")
        try:
            db.execute("UPDATE findings SET payload=zeroblob(500000)")
        except sqlite3.Error as exc:
            errors.append(exc.sqlite_errorcode)
            raise

    monkeypatch.setattr(results, "persist", constrained)
    with pytest.raises(StoreError, match="database_unavailable"):
        cases.analyze(cid)
    assert errors == [sqlite3.SQLITE_FULL]
    assert cases.export(cid)["latest_complete_run"]["run_id"] == first["run_id"]
    with connect(cases.path) as db:
        assert db.execute("SELECT count(*) FROM findings").fetchone()[0] == first["findings"]
