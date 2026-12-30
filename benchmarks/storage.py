"""Run twelve independent persistence trials against temporary synthetic copies."""

import json
import resource
import subprocess
import sys
from pathlib import Path
from statistics import median
from tempfile import TemporaryDirectory
from time import perf_counter
from unittest.mock import patch

from analysis import digest
from correlation import entities

from logsentinel.investigations.models import Details
from logsentinel.investigations.service import Cases
from logsentinel.storage.connection import BoundConnection, backup, connect, status
from logsentinel.storage.queries import Query, statement
from logsentinel.synthetic import generate

WORKLOADS = {"small": 10000, "large": 100000, "pair": 12000, "identities": 10000}


def inputs(root: Path, name: str) -> list[Path]:
    path = root / "a.jsonl"
    if name == "pair":
        other = root / "b.jsonl"
        entities(path, 2000, failures=True)
        entities(other, 2000)
        return [path, other]
    if name == "identities":
        entities(path, 10000)
    else:
        generate(path, WORKLOADS[name], 42)
    return [path]


def measure(cases: Cases, q: Query, expected_index: str):
    sql, params = statement(q)
    with connect(cases.path) as db:
        plan = [r[3] for r in db.execute("EXPLAIN QUERY PLAN " + sql, params)]
    if not any(expected_index in step for step in plan):
        raise RuntimeError(plan)
    timings = []
    for _ in range(7):
        start = perf_counter()
        cases.search(q)
        timings.append((perf_counter() - start) * 1000)
    return median(timings), plan


def trial(root: Path, name: str) -> dict:
    paths = inputs(root, name)
    hashes = [digest(p) for p in paths]
    dest = root / "store.db"
    copy = root / "snapshot.backup"
    journals = []
    execute = BoundConnection.execute

    def observe(db, sql, *args):
        # Sample the actual rollback journal just before each writer commits.
        if sql == "COMMIT" and db.path == dest:
            journal = dest.with_name(dest.name + "-journal")
            if journal.exists():
                journals.append(journal.stat().st_size)
        return execute(db, sql, *args)

    with patch.object(BoundConnection, "execute", observe):
        start = perf_counter()
        status(dest, initialize=True)
        cases = Cases(dest)
        cid = cases.create(Details(title="Synthetic")).case_id
        ready = perf_counter()
        registered = [cases.import_source(cid, p)["digest"] for p in paths]
        imported = perf_counter()
        run = cases.analyze(cid)
        elapsed = perf_counter() - start
        run.pop("run_id")
    if run["events"] != WORKLOADS[name]:
        raise RuntimeError("event mismatch")
    query_ms, plan = measure(
        cases, Query(view="findings", case_id=cid, rule_id="LS-004", limit=20), "finding_rule"
    )
    offset = min(500, max(0, run["assessments"] - 20))
    page_ms, rank = measure(
        cases, Query(view="risk", case_id=cid, limit=20, offset=offset), "risk_rank"
    )
    before = perf_counter()
    backup(dest, copy)
    copied = perf_counter() - before
    q = Query(view="runs", case_id=cid)
    if status(dest) != status(copy) or cases.search(q) != Cases(copy).search(q):
        raise RuntimeError("backup mismatch")
    if hashes != registered or hashes != [digest(p) for p in paths]:
        raise RuntimeError("digest mismatch")
    return dict(
        name=name,
        **run,
        import_seconds=imported - ready,
        total=elapsed,
        eps=run["events"] / elapsed,
        peak_mib=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
        / (1048576 if sys.platform == "darwin" else 1024),
        db_bytes=dest.stat().st_size,
        journal_bytes=max(journals),
        wal_bytes=sum(p.stat().st_size for p in root.glob("*-wal")),
        query_ms=query_ms,
        page_ms=page_ms,
        offset=offset,
        backup_seconds=copied,
        plans=plan + rank,
        sha256=hashes,
    )


if __name__ == "__main__":
    if len(sys.argv) == 2:
        with TemporaryDirectory() as directory:
            print(json.dumps(trial(Path(directory).resolve(), sys.argv[1])))
    else:
        for workload in WORKLOADS:
            for _ in range(3):
                subprocess.run([sys.executable, __file__, workload], check=True)
