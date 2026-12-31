"""One scoped read transaction. Keep locators out of the presentation model."""

import json
from dataclasses import dataclass
from pathlib import Path
from sqlite3 import Connection

from logsentinel.evidence import IngestionError, Limits, evidence
from logsentinel.reporting.models import SOURCE_LIMIT, ReportError, Request
from logsentinel.storage.connection import connect, transaction
from logsentinel.storage.repositories import lookup

SNAPSHOT_LIMIT = 8 * 1024 * 1024


@dataclass(frozen=True)
class Snapshot:
    request: Request
    title: str
    synthetic: bool
    run: dict
    sources: tuple[dict, ...]
    groups: tuple[dict, ...]
    levels: dict
    details: dict[str, tuple[dict, ...]]
    totals: dict[str, int]

    @property
    def omitted(self) -> dict[str, int]:
        return {
            k: n - len(self.details[k]) for k, n in self.totals.items() if n > len(self.details[k])
        }


def completed(db: Connection, req: Request) -> dict:
    row = db.execute(
        "SELECT * FROM runs WHERE case_id=? AND run_id=? AND status='COMPLETE'",
        (req.case_id, req.run_id),
    ).fetchone()
    if not row:
        raise ReportError("complete_run_required")
    return dict(row)


def _check(path: Path, source: dict) -> str:
    try:
        with evidence(path, Limits(file_bytes=source["bytes"])) as guard:
            for _ in guard.chunks:
                pass
            same = guard.sha256 == source["digest"] and guard.size == source["bytes"]
    except IngestionError:
        return "unavailable or changed"
    return "matched at read" if same else "digest mismatch"


def snapshot(path: Path, req: Request) -> Snapshot:
    key = req.case_id, req.run_id
    with connect(path) as db, transaction(db, write=False):
        run = completed(db, req)
        case = lookup(db, req.case_id)
        synthetic = bool(
            db.execute(
                "SELECT 1 FROM audit WHERE case_id=? AND actor='synthetic.demo' "
                "AND action='create'",
                (req.case_id,),
            ).fetchone()
        )

        remaining = SNAPSHOT_LIMIT

        def rows(sql, params=key):
            nonlocal remaining
            result = []
            for row in db.execute(sql, params):
                remaining -= sum(len(v.encode()) for v in row if isinstance(v, str))
                if remaining < 0:
                    raise ReportError("snapshot_limit")
                result.append(dict(row))
            return tuple(result)

        sources = rows(
            "SELECT digest,locator,format,accepted,bytes,imported FROM run_sources "
            "JOIN sources USING(case_id,digest) WHERE case_id=? AND run_id=? "
            "ORDER BY digest LIMIT ?",
            (*key, SOURCE_LIMIT + 1),
        )
        groups = rows(
            "SELECT rule_id,severity,rule_version,count(*) AS n FROM findings "
            "WHERE case_id=? AND run_id=? GROUP BY severity,rule_id,rule_version "
            "ORDER BY n DESC,rule_id LIMIT 25"
        )
        levels = dict(
            db.execute(
                "SELECT level,count(*) FROM assessments WHERE case_id=? AND run_id=? "
                "GROUP BY level",
                key,
            )
        )
        if (
            not 1 <= len(sources) <= SOURCE_LIMIT
            or sum(s["accepted"] for s in sources) != run["events"]
            or len(groups) > 24
            or sum(g["n"] for g in groups) != run["findings"]
            or sum(levels.values()) != run["assessments"]
        ):
            raise ReportError("snapshot_inconsistent")
        details = {}
        totals = {k: run[k] for k in ("findings", "incidents", "assessments", "anomalies")}
        for name in totals:
            details[name] = ()
        if req.type == "executive":
            details["assessments"] = sum(
                (
                    rows(
                        "SELECT payload FROM assessments WHERE case_id=? AND run_id=? "
                        "AND (finding_id IS NULL)=? ORDER BY score DESC,assessment_id LIMIT 3",
                        (*key, incident),
                    )
                    for incident in (True, False)
                ),
                (),
            )
        else:
            details["findings"] = rows(
                "SELECT payload FROM findings WHERE case_id=? AND run_id=? "
                "ORDER BY CASE severity WHEN 'critical' THEN 1 WHEN 'high' THEN 2 "
                "WHEN 'medium' THEN 3 ELSE 4 END, rule_id, finding_id LIMIT ?",
                (*key, req.limit),
            )
            details["incidents"] = rows(
                "SELECT payload FROM incidents WHERE case_id=? AND run_id=? "
                "ORDER BY observed,incident_id LIMIT ?",
                (*key, req.limit),
            )
            details["assessments"] = rows(
                "SELECT payload FROM assessments WHERE case_id=? AND run_id=? "
                "ORDER BY score DESC,assessment_id LIMIT ?",
                (*key, req.limit),
            )
            details["anomalies"] = rows(
                "SELECT payload FROM anomalies WHERE case_id=? AND run_id=? "
                "ORDER BY observed,anomaly_id LIMIT ?",
                (*key, req.limit),
            )
            if any(len(details[k]) != min(n, req.limit) for k, n in totals.items()):
                raise ReportError("snapshot_inconsistent")
        if req.type == "forensic":
            for section, count, query in (
                (
                    "history",
                    "SELECT count(*) FROM runs WHERE case_id=?",
                    "SELECT run_id,finished,kind,status FROM runs WHERE case_id=? "
                    "ORDER BY finished DESC,run_id DESC LIMIT ?",
                ),
                (
                    "audit",
                    "SELECT count(*) FROM audit WHERE case_id=?",
                    "SELECT at,actor,action,outcome,run_id,digest FROM audit WHERE case_id=? "
                    "ORDER BY at DESC,entry DESC LIMIT ?",
                ),
            ):
                totals[section] = db.execute(count, (req.case_id,)).fetchone()[0]
                details[section] = rows(query, (req.case_id, req.limit))
        model = db.execute(
            "SELECT algorithm,model_id,payload FROM models WHERE case_id=? AND run_id=?", key
        ).fetchone()
        if (run["kind"] == "ml") != bool(model):
            raise ReportError("snapshot_inconsistent")
        run["model"] = dict(model) if model else None
        if model:
            card = json.loads(run["model"].pop("payload"))
            run["model"]["history"] = {
                role: tuple(x["sha256"] for x in card[role]) for role in ("training", "calibration")
            }
    for source in sources:
        location = Path(source.pop("locator"))
        source["verification"] = _check(location, source) if req.verify_evidence else "stored only"
    title = case.title if req.profile == "detailed" else "Investigation 01"
    return Snapshot(req, title, synthetic, run, sources, groups, levels, details, totals)
