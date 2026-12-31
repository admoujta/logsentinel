import sqlite3
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from threading import Event

import pytest

from logsentinel.investigations.models import Details
from logsentinel.investigations.service import Cases
from logsentinel.storage import repositories, results
from logsentinel.storage.connection import StoreError, backup, connect, status, transaction
from logsentinel.storage.queries import Query
from logsentinel.synthetic import generate


@pytest.fixture
def completed(tmp_path):
    path = tmp_path / "case.db"
    status(path, initialize=True)
    cases = Cases(path)
    cid = cases.create(Details(title="original")).case_id
    src = tmp_path / "test.jsonl"
    generate(src, 32, 42)
    cases.import_source(cid, src)
    return cases, cid, cases.analyze(cid)["run_id"]


def test_composite_key_isolation(completed, tmp_path):
    cases, cid, rid = completed
    other = cases.create(Details(title="other")).case_id
    cases.import_source(other, tmp_path / "test.jsonl")
    other_run = cases.analyze(other)["run_id"]
    for state in ("IN_PROGRESS", "RESOLVED", "CLOSED", "IN_PROGRESS"):
        cases.transition(cid, state)
    with connect(cases.path) as db:
        tables = [r[0] for r in db.execute("SELECT name FROM sqlite_schema WHERE type='table'")]
        assert len(tables) == 16
        assert (
            sum(len({r[0] for r in db.execute(f"PRAGMA foreign_key_list({t})")}) for t in tables)
            == 25
        )
        for name in tables:
            assert any(r[5] for r in db.execute(f"PRAGMA table_info({name})"))
        assert db.execute("SELECT count(*) FROM migrations").fetchone()[0] == 2
        assert (
            db.execute(
                "SELECT count(*) FROM sqlite_schema WHERE type='index' AND sql IS NOT NULL"
            ).fetchone()[0]
            == 16
        )
        digest = db.execute("SELECT digest FROM sources WHERE case_id=?", (cid,)).fetchone()[0]
        for t in (
            "run_sources",
            "findings",
            "finding_refs",
            "incidents",
            "members",
            "assessments",
            "assessment_refs",
            "audit",
        ):
            with pytest.raises(sqlite3.IntegrityError, match="FOREIGN KEY"), transaction(db):
                db.execute(
                    f"UPDATE {t} SET run_id=? WHERE case_id=? AND run_id=?", (other_run, cid, rid)
                )
        for t in ("finding_refs", "assessment_refs"):
            with pytest.raises(sqlite3.IntegrityError, match="FOREIGN KEY"), transaction(db):
                db.execute(f"UPDATE {t} SET ordinal=ordinal+10000 WHERE case_id=?", (cid,))
        # A valid event in this case still needs a valid source for this exact run.
        later = tmp_path / "later.jsonl"
        generate(later, 16, 42)
        new = cases.import_source(cid, later)["digest"]
        assert new != digest
        with pytest.raises(sqlite3.IntegrityError, match="FOREIGN KEY"), transaction(db):
            db.execute(
                "UPDATE assessment_refs SET digest=? WHERE case_id=? AND ordinal<=16", (new, cid)
            )
        assert not db.execute("PRAGMA foreign_key_check").fetchall()
    assert cases.search(Query(view="runs", case_id=cid, digest=new)) == []
    later_run = cases.analyze(cid)["run_id"]
    with connect(cases.path) as db:
        for table, columns in [
            ("finding_refs", "finding_id,digest,ordinal,position"),
            ("assessment_refs", "assessment_id,digest,ordinal"),
        ]:
            with pytest.raises(sqlite3.IntegrityError, match="FOREIGN KEY"), transaction(db):
                db.execute(
                    f"INSERT INTO {table} SELECT case_id,?,{columns} FROM {table} "
                    "WHERE case_id=? AND run_id=? AND digest=? LIMIT 1",
                    (rid, cid, later_run, new),
                )
        assert not db.execute("PRAGMA foreign_key_check").fetchall()


def test_ml_foreign_associations(completed, tmp_path):
    cases, cid, rid = completed
    other = cases.create(Details(title="different")).case_id
    cases.import_source(other, tmp_path / "test.jsonl")
    different_run = cases.analyze(other)["run_id"]
    with connect(cases.path) as db, transaction(db):
        digest, fid = db.execute(
            "SELECT digest,finding_id FROM findings WHERE case_id=? LIMIT 1", (cid,)
        ).fetchone()
        with pytest.raises(sqlite3.IntegrityError, match="FOREIGN KEY"):
            db.execute(
                "INSERT INTO models VALUES(?,?,?,'test',1,'{}')", (cid, different_run, "a" * 64)
            )
        db.execute("INSERT INTO models VALUES(?,?,?,'test',1,'{}')", (cid, rid, "a" * 64))
        db.execute(
            "INSERT INTO anomalies VALUES(?,?,?, ?,1,'test',0.8,0.5,'{}')",
            (cid, rid, "b" * 64, digest),
        )
        db.execute("INSERT INTO corroborations VALUES(?,?,?,?)", (cid, rid, "b" * 64, fid))
        for t in ("models", "anomalies", "corroborations"):
            with pytest.raises(sqlite3.IntegrityError, match="FOREIGN KEY"):
                db.execute(f"UPDATE {t} SET run_id=? WHERE case_id=?", (different_run, cid))
        assert not db.execute("PRAGMA foreign_key_check").fetchall()


@pytest.mark.parametrize("operation", ["analyze", "update"])
def test_concurrent_writer(completed, monkeypatch, operation):
    cases, cid, rid = completed
    started, release = Event(), Event()
    audit = repositories.audit

    def pause(*args, **kwargs):
        audit(*args, **kwargs)
        started.set()
        assert release.wait(15)

    action = cases.analyze if operation == "analyze" else lambda c: cases.update(c, title="edited")
    with ThreadPoolExecutor(max_workers=1) as pool, monkeypatch.context() as patch:
        patch.setattr(repositories, "audit", pause)
        task = pool.submit(action, cid)
        try:
            assert started.wait(15)
            with pytest.raises(StoreError, match="sidecar"):
                action(cid)
        finally:
            release.set()
        task.result()
    runs = cases.search(Query(view="runs", case_id=cid))
    assert rid in {r["run_id"] for r in runs}
    assert len(runs) == (2 if operation == "analyze" else 1)
    assert cases.show(cid).title == ("edited" if operation == "update" else "original")


def test_reader_blocks_real_commit(completed):
    cases, cid, rid = completed
    with connect(cases.path) as reader, transaction(reader, write=False):
        assert reader.execute("SELECT run_id FROM runs").fetchone()[0] == rid
        with pytest.raises(StoreError, match="database_locked"):
            cases.analyze(cid)
    assert [r["run_id"] for r in cases.search(Query(view="runs", case_id=cid))] == [rid]
    assert status(cases.path)["integrity"] == "ok"


@pytest.mark.parametrize("failure", ["audit", "memory"])
def test_late_resource_failure(completed, monkeypatch, failure):
    cases, cid, rid = completed
    complete = results.complete

    def fail(db, *args):
        complete(db, *args)
        if failure == "memory":
            raise MemoryError
        db.set_authorizer(
            lambda op, t, *args: (
                sqlite3.SQLITE_DENY
                if op == sqlite3.SQLITE_INSERT and t == "audit"
                else sqlite3.SQLITE_OK
            )
        )

    monkeypatch.setattr(results, "complete", fail)
    with pytest.raises(MemoryError if failure == "memory" else StoreError):
        cases.analyze(cid)
    with connect(cases.path) as db:
        assert [r[0] for r in db.execute("SELECT run_id FROM runs WHERE status='COMPLETE'")] == [
            rid
        ]
        assert {r[0] for r in db.execute("SELECT run_id FROM findings")} == {rid}
        assert (
            db.execute(
                "SELECT count(*) FROM audit WHERE action='analyze' AND outcome='OK'"
            ).fetchone()[0]
            == 1
        )


def test_abrupt_exit_recovery(completed, tmp_path):
    cases, cid, rid = completed
    snapshot = tmp_path / "prior.backup"
    backup(cases.path, snapshot)
    child = """
import os,sys
from pathlib import Path
from logsentinel.investigations.service import Cases
from logsentinel.storage import results
original=results.persist
def terminate(db,*args):
    db.execute("PRAGMA cache_size=2")
    original(db,*args)
    os._exit(77)
results.persist=terminate
Cases(Path(sys.argv[1])).analyze(sys.argv[2])
"""
    proc = subprocess.run([sys.executable, "-I", "-c", child, cases.path, cid], timeout=30)
    assert proc.returncode == 77
    with pytest.raises(StoreError, match="sidecar"):
        status(cases.path)
    restored = tmp_path / "restored.db"
    backup(snapshot, restored)
    # Only this process-created, trusted test journal goes through native recovery.
    with closing(sqlite3.connect(cases.path)) as db:
        db.execute("PRAGMA foreign_keys=ON")
        assert db.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
    query = Query(view="runs", case_id=cid)
    assert cases.search(query) == Cases(restored).search(query)
    assert [r["run_id"] for r in cases.search(query)] == [rid]
