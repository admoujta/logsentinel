"""Single-case reads, writes and physical observation staging."""

from pathlib import Path
from sqlite3 import Connection
from uuid import uuid4

from logsentinel.events import SecurityEvent
from logsentinel.evidence import IngestionError, Limits, evidence
from logsentinel.ingestion import ingest
from logsentinel.investigations.models import Details, Investigation, Status
from logsentinel.storage.migrations import StoreError, now

BATCH = 512
MAX_IMPORT_EVENTS = 150_000


def lookup(db: Connection, case_id: str) -> Investigation:
    row = db.execute("SELECT * FROM cases WHERE case_id=?", (case_id,)).fetchone()
    if row is None:
        raise StoreError("case_not_found")
    return Investigation.model_validate(dict(row))


def create(db: Connection, data: Details) -> Investigation:
    case_id = uuid4().hex
    stamp = now()
    db.execute(
        "INSERT INTO cases VALUES(?,?,?,?,'OPEN',?,?,?,NULL,NULL)",
        (case_id, data.title, data.description, data.analyst, data.priority, stamp, stamp),
    )
    return lookup(db, case_id)


def update(db: Connection, case_id: str, data: Details) -> Investigation:
    db.execute(
        "UPDATE cases SET title=?,description=?,analyst=?,priority=?,modified=? WHERE case_id=?",
        (data.title, data.description, data.analyst, data.priority, now(), case_id),
    )
    return lookup(db, case_id)


def transition(db: Connection, case_id: str, state: Status, actor: str) -> Investigation:
    stamp = now()
    closed = state == "CLOSED"
    db.execute(
        "UPDATE cases SET status=?,closed=?,closed_by=?,modified=? WHERE case_id=?",
        (state, stamp if closed else None, actor if closed else None, stamp, case_id),
    )
    return lookup(db, case_id)


def audit(
    db: Connection,
    case_id: str,
    actor: str,
    action: str,
    outcome: str = "OK",
    run_id: str | None = None,
    digest: str | None = None,
) -> None:
    db.execute(
        "INSERT INTO audit(case_id,run_id,at,actor,action,outcome,digest) VALUES(?,?,?,?,?,?,?)",
        (case_id, run_id, now(), actor, action, outcome, digest),
    )


def register(db: Connection, case_id: str, path: Path, actor: str) -> dict:
    """Keep rows provisional through verified replay, including the final file guard."""
    with evidence(path, Limits()) as guard:
        key = (case_id, guard.sha256)
        previous = db.execute(
            "SELECT format,accepted FROM sources WHERE case_id=? AND digest=?", key
        ).fetchone()
        batch = []
        delivered = 0
        contiguous = True

        def flush():
            db.executemany("INSERT INTO events VALUES(?,?,?,?,?,?,?,?,?)", batch)
            batch.clear()

        def stage(n: int, event: SecurityEvent):
            nonlocal delivered, contiguous
            delivered += 1
            if delivered > MAX_IMPORT_EVENTS:
                raise StoreError("max_events")
            if n != delivered:
                contiguous = False
            if previous is None and contiguous:
                batch.append(
                    (
                        *key,
                        n,
                        event.timestamp.isoformat(timespec="microseconds"),
                        event.action,
                        event.outcome,
                        event.host,
                        event.user,
                        str(event.source_ip) if event.source_ip else None,
                    )
                )
                if len(batch) == BATCH:
                    flush()

        summary = ingest(path, on_event=stage)
        if summary.rejected:
            raise StoreError("rejected_records")
        if not contiguous or delivered != summary.accepted or not delivered:
            raise StoreError("partial_replay")
        if summary.sha256 != guard.sha256:
            raise IngestionError("source_changed")
        fmt = summary.format.value
        if previous is not None:
            if tuple(previous) != (fmt, delivered):
                raise StoreError("conflicting_import")
            db.execute(
                "UPDATE sources SET locator=? WHERE case_id=? AND digest=?",
                (str(path.absolute()), *key),
            )
        else:
            flush()
            count, size, records = db.execute(
                "SELECT count(*),coalesce(sum(bytes),0),coalesce(sum(accepted),0) "
                "FROM sources WHERE case_id=?",
                (case_id,),
            ).fetchone()
            # Keep every case within the highest configurable deterministic budget.
            if count >= 32 or size + guard.size > 2**30 or records + delivered > 1_000_000:
                raise StoreError("case_capacity")
            db.execute(
                "INSERT INTO sources VALUES(?,?,?,?,?,?,1,?,0)",
                (*key, str(path.absolute()), guard.size, fmt, now(), delivered),
            )
        audit(db, case_id, actor, "import", "DUPLICATE" if previous else "OK", digest=guard.sha256)
        for _ in guard.chunks:
            pass
    return dict(
        digest=guard.sha256,
        format=fmt,
        accepted=delivered,
        rejected=0,
        duplicate=previous is not None,
    )
