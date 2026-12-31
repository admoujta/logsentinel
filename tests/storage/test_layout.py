import sqlite3
from contextlib import closing

import pytest

from logsentinel.investigations.models import Details
from logsentinel.investigations.service import Cases
from logsentinel.storage.connection import StoreError, backup, connect, status, transaction
from logsentinel.storage.migrations import migrate
from logsentinel.storage.queries import Query, statement
from logsentinel.synthetic import generate


@pytest.mark.parametrize("legacy", [True, False])
def test_layout_and_copy(tmp_path, legacy):
    path = tmp_path / "case.db"
    if legacy:
        path.touch(mode=0o600)
        with closing(sqlite3.connect(path)) as db, db:
            db.execute("PRAGMA foreign_keys=ON")
            db.execute("PRAGMA page_size=4096")
            db.execute("BEGIN IMMEDIATE")
            migrate(db, fresh=True, upgrade=True)
    status(path, initialize=True)
    restored = tmp_path / "restored.db"
    backup(path, restored)
    for p in (path, restored):
        with connect(p) as db:
            size = db.execute("PRAGMA page_size").fetchone()[0]
            assert size == (4096 if legacy else 16384)
            assert size * db.execute("PRAGMA max_page_count").fetchone()[0] == 2**31
    with connect(path) as db:
        db.execute("DROP INDEX case_date")
    with pytest.raises(StoreError, match="schema_mismatch"):
        status(path)
    assert status(restored)["integrity"] == "ok"


def test_scoped_offset_with_ties_and_large_events(tmp_path):
    p = tmp_path / "case.db"
    status(p, initialize=True)
    cases = Cases(p)
    src = tmp_path / "src.jsonl"
    generate(src, 32, 42)
    for title in ("other", "current"):
        cid = cases.create(Details(title=title)).case_id
        digest = cases.import_source(cid, src)["digest"]
        runs = [cases.analyze(cid)["run_id"] for _ in range(2)]
    for options in ({}, {"digest": digest, "level": "HIGH"}, {"run_id": runs[0], "min_score": 10}):
        query = Query(view="risk", case_id=cid, **options)
        expected = cases.search(query)
        assert len(expected) > 1 and {r["run_id"] for r in expected} <= set(runs)
        for offset in range(0, len(expected) + 1, 2):
            result = cases.search(
                Query(view="risk", case_id=cid, offset=offset, limit=2, **options)
            )
            assert result == expected[offset : offset + 2]
    with connect(p) as db, transaction(db):
        sql, args = statement(Query(view="risk", case_id=cid, offset=25))
        plan = [r[3] for r in db.execute("EXPLAIN QUERY PLAN " + sql, args)]
        assert any("COVERING INDEX risk_rank" in line for line in plan)
        db.execute("UPDATE events SET host=? WHERE case_id=?", ("x" * 150000, cid))
    with pytest.raises(StoreError, match="page_bytes"):
        cases.search(Query(view="events", case_id=cid, limit=50))
