"""Separate diagnostics on regenerated synthetic data. Exclude profiler times from trials."""

import cProfile
import hashlib
import json
import pstats
import subprocess
import sys
from collections import Counter
from itertools import batched
from pathlib import Path
from tempfile import TemporaryDirectory
from time import perf_counter
from unittest.mock import patch
from uuid import uuid4

from analysis import digest
from storage import inputs
from storage_pages import layout

from logsentinel.investigations.models import Details
from logsentinel.investigations.service import Cases
from logsentinel.storage import results
from logsentinel.storage.connection import connect, status, transaction

INSERT = "INSERT INTO findings VALUES(?,?,?,?,?,?,?,?,?)"


def page_stats(path: Path):
    with connect(path) as db:
        native = db.execute("SELECT sqlite_compileoption_used('ENABLE_DBSTAT_VTAB')").fetchone()[0]
    if native:
        return layout(path)
    helper = Path(__file__).with_name("storage_pages.py")
    return json.loads(subprocess.check_output(["python3.12", "-I", helper, path]))


def payloads(db, table):
    seen = set()
    counts = Counter()
    for (text,) in db.execute(f"SELECT payload FROM {table}"):
        data = text.encode()
        seen.add(hashlib.sha256(data).digest())
        counts["rows"] += 1
        counts["bytes"] += len(data)
        counts["field_names"] += sum(len(k) + 3 for k in json.loads(text))
    return dict(counts, unique=len(seen))


def compare(db):
    # Disposable fixture only. Roll back every probe, including changes to secondary indexes.
    run = uuid4().hex
    sample = [
        (row[0], run, *row[2:])
        for row in db.execute("SELECT * FROM findings ORDER BY observed, finding_id LIMIT 2048")
    ]
    db.execute("SAVEPOINT fixture")
    db.execute(
        "INSERT INTO runs SELECT case_id,?,kind,engine,config_id,started,finished,"
        "status,events,findings,incidents,assessments,anomalies FROM runs",
        (run,),
    )
    db.execute("INSERT INTO run_sources SELECT case_id,?,digest FROM run_sources", (run,))
    stats = []
    for iteration in range(3):
        for mode in ("single", "batch", "primary"):
            db.execute("SAVEPOINT probe")
            if mode == "primary":
                for index in ("finding_rule", "finding_level", "finding_time", "finding_source"):
                    db.execute("DROP INDEX " + index)
            # Distinguish the prepared EXPLAIN statements across temporary schema changes.
            plan_sql = "EXPLAIN " + INSERT + (" /* primary */" if mode == "primary" else "")
            opcodes = Counter(row[1] for row in db.execute(plan_sql, sample[0]))
            if db.execute("PRAGMA foreign_keys").fetchone()[0] != 1:
                raise RuntimeError("foreign keys disabled")
            start = perf_counter()
            if mode == "single":
                for row in sample:
                    db.execute(INSERT, row)
            else:
                for part in batched(sample, 256):
                    db.executemany(INSERT, part)
            stats.append((iteration, mode, len(sample), perf_counter() - start, dict(opcodes)))
            db.execute("ROLLBACK TO probe")
            db.execute("RELEASE probe")
    db.execute("ROLLBACK TO fixture")
    db.execute("RELEASE fixture")
    return stats


def profile(root: Path, name: str):
    (source,) = inputs(root, name)
    original = digest(source)
    dest = root / "store.db"
    status(dest, initialize=True)
    cases = Cases(dest)
    cid = cases.create(Details(title="Profile")).case_id
    if cases.import_source(cid, source)["digest"] != original:
        raise RuntimeError("import mismatch")
    profiler = cProfile.Profile()
    persist = results.persist

    def instrument(*args):
        return profiler.runcall(persist, *args)

    with patch.object(results, "persist", instrument):
        cases.analyze(cid)
    stats = pstats.Stats(profiler)
    info = dict(
        layout=page_stats(dest),
        sha256=original,
        profile_seconds=stats.total_tt,
        calls=[
            (k[2], v[1], v[2], v[3])
            for k, v in stats.stats.items()
            if k[2] in ("model_dump_json", "persist", "execute") or "sqlite3.Connection" in k[2]
        ],
    )
    with connect(dest) as db, transaction(db):
        names = [r[0] for r in db.execute("SELECT name FROM sqlite_schema WHERE type='table'")]
        info["counts"] = {t: db.execute(f"SELECT count(*) FROM {t}").fetchone()[0] for t in names}
        info["keys"] = sum(
            len({r[0] for r in db.execute(f"PRAGMA foreign_key_list({t})")}) for t in names
        )
        info["payloads"] = {t: payloads(db, t) for t in ("findings", "incidents", "assessments")}
        info["labels"] = tuple(
            db.execute(
                "SELECT count(distinct host),count(distinct user),"
                "count(distinct action),count(distinct outcome),"
                "count(distinct source_ip) FROM events"
            ).fetchone()
        )
        info["probes"] = compare(db)
    status(dest)
    if digest(source) != original:
        raise RuntimeError("changed evidence")
    print(json.dumps(info))


if __name__ == "__main__":
    with TemporaryDirectory() as folder:
        profile(Path(folder).resolve(), sys.argv[1] if len(sys.argv) > 1 else "large")
