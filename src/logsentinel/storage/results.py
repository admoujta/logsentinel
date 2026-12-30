"""Insert validated domain objects without buffering a second serialized result set."""

from importlib.metadata import version
from sqlite3 import Connection

from logsentinel.correlation.models import SecurityIncident
from logsentinel.detection.models import SecurityFinding
from logsentinel.investigations.models import Attempt
from logsentinel.ml.hybrid import Report
from logsentinel.risk.engine import RiskResult
from logsentinel.storage.migrations import StoreError, now


def sources(db: Connection, case_id: str, limit: int):
    rows = db.execute(
        "SELECT digest,locator,format,accepted,bytes FROM sources "
        "WHERE case_id=? ORDER BY digest LIMIT ?",
        (case_id, limit + 1),
    ).fetchall()
    if not 1 <= len(rows) <= limit:
        raise StoreError("input_count")
    return rows


def attempt(db: Connection, run: Attempt) -> None:
    db.execute(
        "INSERT INTO runs VALUES(?,?,?,?,?,?,?,'FAILED',0,0,0,0,0)",
        (
            run.case_id,
            run.run_id,
            run.kind,
            version("logsentinel"),
            run.config_id,
            run.started,
            now(),
        ),
    )


def persist(
    db: Connection,
    run: Attempt,
    findings: tuple[SecurityFinding, ...],
    incidents: tuple[SecurityIncident, ...],
    risk: RiskResult,
    ml: Report | None,
) -> dict:
    key = run.case_id, run.run_id
    attempt(db, run)
    db.executemany(
        "INSERT INTO run_sources VALUES(?,?,?)", ((*key, d) for d in risk.evidence_digests)
    )
    for f in findings:
        uid = f.finding_id
        db.execute(
            "INSERT INTO findings VALUES(?,?,?,?,?,?,?,?,?)",
            (
                *key,
                uid,
                f.evidence_sha256,
                f.rule_id,
                f.rule_version,
                f.severity,
                f.last_observed.isoformat(timespec="microseconds"),
                f.model_dump_json(),
            ),
        )
        db.executemany(
            "INSERT INTO finding_refs VALUES(?,?,?,?,?,?)",
            ((*key, uid, f.evidence_sha256, n, i) for i, n in enumerate(f.record_references)),
        )
    for incident in incidents:
        uid = incident.incident_id
        db.execute(
            "INSERT INTO incidents VALUES(?,?,?,?,?)",
            (
                *key,
                uid,
                incident.last_observed.isoformat(timespec="microseconds"),
                incident.model_dump_json(),
            ),
        )
        db.executemany(
            "INSERT INTO members VALUES(?,?,?,?,?)",
            ((*key, uid, fid, i) for i, fid in enumerate(incident.finding_ids)),
        )
    for a in risk.assessments:
        uid = a.assessment_id
        subject = (a.subject_id, None) if a.subject_type == "finding" else (None, a.subject_id)
        db.execute(
            "INSERT INTO assessments VALUES(?,?,?,?,?,?,?,?,?)",
            (*key, uid, *subject, a.score, a.classification, a.policy_id, a.model_dump_json()),
        )
        db.executemany(
            "INSERT INTO assessment_refs VALUES(?,?,?,?,?)",
            ((*key, uid, r.sha256, r.ordinal) for r in a.references),
        )
    anomalies = 0
    if ml:
        card = ml.model
        db.execute(
            "INSERT INTO models VALUES(?,?,?,?,1,?)",
            (*key, card.model_id, card.algorithm, card.model_dump_json()),
        )
        for w in ml.windows:
            uid = w.anomaly_id
            if uid is None:
                continue
            db.execute(
                "INSERT INTO anomalies VALUES(?,?,?,?,?,?,?,?,?)",
                (
                    *key,
                    uid,
                    w.sha256,
                    w.ordinals[0],
                    w.start.isoformat(timespec="microseconds"),
                    w.score,
                    w.threshold,
                    w.model_dump_json(),
                ),
            )
            db.executemany(
                "INSERT INTO corroborations VALUES(?,?,?,?)",
                ((*key, uid, fid) for fid in w.finding_ids),
            )
            anomalies += 1
    return dict(
        events=risk.events,
        findings=len(findings),
        incidents=len(incidents),
        assessments=len(risk.assessments),
        anomalies=anomalies,
    )


def complete(db: Connection, run: Attempt, counts: dict) -> None:
    db.execute(
        "UPDATE runs SET status='COMPLETE',finished=?,events=?,findings=?,incidents=?,"
        "assessments=?,anomalies=? WHERE case_id=? AND run_id=?",
        (
            now(),
            counts["events"],
            counts["findings"],
            counts["incidents"],
            counts["assessments"],
            counts["anomalies"],
            run.case_id,
            run.run_id,
        ),
    )
