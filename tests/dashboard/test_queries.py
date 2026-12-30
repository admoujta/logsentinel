import sqlite3

import pytest

from logsentinel.dashboard.queries import Scope, mapping, overview, signals
from logsentinel.storage.connection import StoreError


def test_aggregate(seeded, tmp_path):
    import shutil

    path = tmp_path / "copy.db"
    shutil.copy(seeded / "demo.db", path)
    with sqlite3.connect(path) as db:
        rows = db.execute("SELECT case_id,run_id,kind FROM runs").fetchall()
        for cid, rid, _kind in rows:
            scope = Scope(case_id=cid, run_id=rid)
            result = overview(path, scope)
            for table, label in zip(
                ("events", "incidents", "anomalies"),
                ("Events", "Incidents", "Anomalies"),
                strict=True,
            ):
                sql = "SELECT count(*) FROM " + table + " WHERE case_id=?"
                args = (cid,)
                if table != "events":
                    sql += " AND run_id=?"
                    args += (rid,)
                assert sum(result["timeline"][label]) == db.execute(sql, args).fetchone()[0]
                assert len(result["timeline"][label]) <= 48
            assert sum(result["rules"].values()) == sum(result["severity"].values()) == 98
            assert sum(result["scores"].values()) == sum(result["bands"].values()) == 54
            assert tuple(mapping(path, scope, "T1078")) == (28, 28)
            assert result["files"] == 2 and result["rejected"] == 0
            assert sum(signals(path, scope)[1].values()) == result["run"]["anomalies"]
        with pytest.raises(StoreError):
            overview(path, Scope(case_id=rows[0][0], run_id=rows[-1][1]))
        db.execute("UPDATE runs SET events=0")
        db.commit()
        with pytest.raises(StoreError, match="manifest_mismatch"):
            overview(path, scope)
