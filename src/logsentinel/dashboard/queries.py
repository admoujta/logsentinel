"""Read narrow projections from a single committed run. No session or global cache."""

from collections import Counter
from datetime import datetime, timedelta
from pathlib import Path
from sqlite3 import Connection

from logsentinel.correlation.models import Frozen
from logsentinel.dashboard.demo import ACTOR, PRIMARY
from logsentinel.detection.rules import GUIDANCE
from logsentinel.investigations.models import Identity
from logsentinel.storage.connection import StoreError, connect, transaction
from logsentinel.storage.queries import Query, page


class Scope(Frozen):
    case_id: Identity
    run_id: Identity

    @property
    def keys(self):
        return (self.case_id, self.run_id)


def demo_case(path: Path):
    with connect(path) as db:
        row = db.execute(
            "SELECT case_id FROM cases JOIN audit USING(case_id) "
            "WHERE title=? AND actor=? AND action='create' "
            "ORDER BY created DESC,case_id DESC LIMIT 1",
            (PRIMARY, ACTOR),
        ).fetchone()
        return row[0] if row else None


def synthetic(path: Path, cid: str) -> bool:
    with connect(path) as db:
        return bool(
            db.execute(
                "SELECT 1 FROM audit WHERE case_id=? AND actor=? AND action='create' LIMIT 1",
                (cid, ACTOR),
            ).fetchone()
        )


def timeline(db: Connection, scope: Scope) -> dict:
    events = "events JOIN run_sources USING(case_id,digest)"
    where = " WHERE case_id=? AND run_id=?"
    first, last = db.execute(
        "SELECT min(occurred),max(occurred) FROM " + events + where, scope.keys
    ).fetchone()
    earliest = db.execute("SELECT min(observed) FROM anomalies" + where, scope.keys).fetchone()[0]
    start = datetime.fromisoformat(min(first, earliest or first)).replace(microsecond=0)
    duration = int((datetime.fromisoformat(last) - start).total_seconds())
    step = duration // 48 + 1
    times = [start + timedelta(seconds=i) for i in range(0, duration + 1, step)]
    output = {"time": times}
    for name, table, column in (
        ("Events", events, "occurred"),
        ("Incidents", "incidents", "observed"),
        ("Anomalies", "anomalies", "observed"),
    ):
        values = [0] * len(times)
        rows = db.execute(
            f"SELECT (CAST(strftime('%s',substr({column},1,19)) AS INTEGER)-?)/?,count(*) "
            f"FROM {table}" + where + " GROUP BY 1 LIMIT 49",
            (int(start.timestamp()), step, *scope.keys),
        )
        for bucket, count in rows:
            # A model window can begin before the first event in the run.
            values[bucket] += count
        output[name] = values
    return output


def overview(path: Path, scope: Scope) -> dict:
    with connect(path) as db, transaction(db, write=False):
        runs = page(db, Query(view="runs", **scope.model_dump(), run_state="COMPLETE"))
        if not runs:
            raise StoreError("no_complete_run")
        run = runs[0]
        where = " WHERE case_id=? AND run_id=?"

        def select(sql, suffix=""):
            return db.execute(sql + where + suffix, scope.keys).fetchall()

        files, events, rejected = select(
            "SELECT count(*),sum(accepted),sum(rejected) FROM sources "
            "JOIN run_sources USING(case_id,digest)"
        )[0]
        if not files or events != run["events"]:
            raise StoreError("manifest_mismatch")
        rules = Counter()
        severity = Counter()
        for rule, level, n in select(
            "SELECT rule_id,severity,count(*) FROM findings", " GROUP BY rule_id,severity LIMIT 24"
        ):
            rules[rule] += n
            severity[level] += n
        scores = Counter()
        bands = Counter()
        for score, level, n in select(
            "SELECT score,level,count(*) FROM assessments", " GROUP BY score,level LIMIT 404"
        ):
            scores[score] += n
            bands[level] += n
        return dict(
            run=run,
            files=files,
            rejected=rejected,
            rules=rules,
            severity=severity,
            bands=bands,
            scores=scores,
            unmatched=run["findings"] - select("SELECT count(*) FROM members")[0][0],
            timeline=timeline(db, scope),
            recent=select(
                "SELECT observed,rule_id,severity,finding_id FROM findings",
                " ORDER BY observed DESC,finding_id DESC LIMIT 5",
            ),
            incidents=select(
                "SELECT observed,incident_id FROM incidents",
                " ORDER BY observed DESC,incident_id DESC LIMIT 5",
            ),
        )


def mapping(path: Path, scope: Scope, technique: str):
    rules = [key for key, guide in GUIDANCE.items() if technique in guide.mitre]
    with connect(path) as db:
        return db.execute(
            "SELECT count(*),count(DISTINCT incident_id) FROM findings "
            "LEFT JOIN members USING(case_id,run_id,finding_id) "
            "WHERE case_id=? AND run_id=? AND rule_id IN (" + ",".join("?" for _ in rules) + ")",
            (*scope.keys, *rules),
        ).fetchone()


def signals(path: Path, scope: Scope):
    with connect(path) as db, transaction(db, write=False):
        count = db.execute(
            "SELECT count(*) FROM corroborations WHERE case_id=? AND run_id=?", scope.keys
        ).fetchone()[0]
        limits = db.execute(
            "SELECT min(score),max(score) FROM anomalies WHERE case_id=? AND run_id=?", scope.keys
        ).fetchone()
        start, end = limits
        bins = {}
        if start is not None:
            width = (end - start) / 20 or 1
            rows = db.execute(
                "SELECT min(19,CAST((score-?)/? AS INTEGER)),count(*) FROM anomalies "
                "WHERE case_id=? AND run_id=? GROUP BY 1 ORDER BY 1 LIMIT 20",
                (start, width, *scope.keys),
            )
            bins = {start + i * width: n for i, n in rows}
        return count, bins


def memberships(path: Path, scope: Scope, rows: list[dict]):
    ids = [row["finding_id"] for row in rows[:15]]
    with connect(path) as db:
        return dict(
            db.execute(
                "SELECT finding_id,incident_id FROM members "
                "WHERE case_id=? AND run_id=? AND finding_id IN ("
                + ",".join("?" for _ in ids)
                + ") LIMIT 15",
                (*scope.keys, *ids),
            )
        )
