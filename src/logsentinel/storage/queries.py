"""Fixed projections and ordering. Only bound parameters carry external values."""

import json
from datetime import UTC
from sqlite3 import Connection
from typing import Literal, Self

from pydantic import AwareDatetime, Field, model_validator

from logsentinel.correlation.models import Frozen
from logsentinel.detection.models import Digest, RuleId, Severity
from logsentinel.investigations.models import Identity, Status
from logsentinel.risk.config import Band
from logsentinel.storage.migrations import StoreError

View = Literal[
    "cases",
    "sources",
    "events",
    "runs",
    "findings",
    "incidents",
    "risk",
    "anomalies",
    "models",
    "history",
]
# table, projection, time column, stable order, filterable fields
VIEWS = {
    "cases": ("cases", "*", "created", "created DESC,case_id DESC", {"status", "title_search"}),
    "sources": (
        "sources",
        "case_id,digest,bytes,format,imported,verified,accepted,rejected",
        "imported",
        "digest",
        {"digest"},
    ),
    "events": ("events", "*", "occurred", "occurred,digest,ordinal", {"digest"}),
    "runs": (
        "runs",
        "*",
        "finished",
        "finished DESC,run_id DESC",
        {"run_id", "digest", "run_state"},
    ),
    "findings": (
        "findings",
        "run_id,payload",
        "observed",
        "observed,run_id,finding_id",
        {"run_id", "severity", "finding_id", "rule_id", "digest", "incident_id"},
    ),
    "incidents": (
        "incidents",
        "run_id,payload",
        "observed",
        "observed,run_id,incident_id",
        {"run_id", "incident_id", "digest"},
    ),
    "risk": (
        "assessments",
        "run_id,payload",
        None,
        "score DESC,run_id,assessment_id",
        {"run_id", "incident_id", "level", "min_score", "max_score", "digest"},
    ),
    "anomalies": (
        "anomalies",
        "run_id,payload",
        "observed",
        "observed,run_id,anomaly_id",
        {"run_id", "digest"},
    ),
    "models": ("models", "run_id,experimental,payload", None, "run_id", {"run_id"}),
    "history": ("audit", "*", "at", "at DESC,entry DESC", {"run_id", "digest", "outcome"}),
}
SPECIAL = {
    ("cases", "title_search"): "instr(lower(title),lower(?))>0",
    ("runs", "run_state"): "status=?",
    ("runs", "digest"): "EXISTS (SELECT 1 FROM run_sources s WHERE s.case_id=t.case_id "
    "AND s.run_id=t.run_id AND s.digest=?)",
    ("risk", "digest"): "EXISTS (SELECT 1 FROM assessment_refs s WHERE s.case_id=t.case_id "
    "AND s.run_id=t.run_id AND s.assessment_id=t.assessment_id AND s.digest=?)",
    ("incidents", "digest"): "EXISTS (SELECT 1 FROM members m JOIN findings f "
    "USING(case_id,run_id,finding_id) WHERE m.case_id=t.case_id "
    "AND m.run_id=t.run_id AND m.incident_id=t.incident_id AND f.digest=?)",
    ("findings", "incident_id"): "EXISTS (SELECT 1 FROM members m WHERE m.case_id=t.case_id "
    "AND m.run_id=t.run_id AND m.finding_id=t.finding_id AND m.incident_id=?)",
    ("risk", "min_score"): "score>=?",
    ("risk", "max_score"): "score<=?",
}


class Query(Frozen):
    view: View
    case_id: Identity | None = None
    title_search: str | None = Field(default=None, min_length=1, max_length=160)
    finding_id: Digest | None = None
    run_state: Literal["COMPLETE", "FAILED"] | None = None
    outcome: Literal["OK", "FAILED", "DUPLICATE"] | None = None
    status: Status | None = None
    since: AwareDatetime | None = None
    until: AwareDatetime | None = None
    run_id: Identity | None = None
    digest: Digest | None = None
    incident_id: Digest | None = None
    rule_id: RuleId | None = None
    severity: Severity | None = None
    level: Band | None = None
    min_score: int | None = Field(default=None, ge=0, le=100)
    max_score: int | None = Field(default=None, ge=0, le=100)
    limit: int = Field(default=25, ge=1, le=100)
    offset: int = Field(default=0, ge=0, le=2_000_000)

    @model_validator(mode="after")
    def validate_scope(self) -> Self:
        if (self.view == "cases") != (self.case_id is None):
            raise ValueError("case scope required")
        if self.since and self.until and self.since >= self.until:
            raise ValueError("invalid date range")
        if (
            self.min_score is not None
            and self.max_score is not None
            and self.min_score > self.max_score
        ):
            raise ValueError("invalid score range")
        return self


def statement(query: Query) -> tuple[str, list]:
    table, columns, date, order, allowed = VIEWS[query.view]
    clauses = []
    args = []
    for name, value in query:
        if value is None or name in ("view", "limit", "offset"):
            continue
        if name in ("since", "until") and date:
            clauses.append(date + (">=?" if name == "since" else "<?"))
            value = value.astimezone(UTC).isoformat(timespec="microseconds")
        elif name == "case_id" or name in allowed:
            clauses.append(SPECIAL.get((query.view, name), name + "=?"))
        else:
            raise StoreError("unsupported_filter")
        args.append(value)
    where = " WHERE " + " AND ".join(clauses) if clauses else ""
    if query.view == "risk" and query.offset:
        # Page over narrow keys first. Fetch large snapshots only for the requested slice.
        return (
            f"SELECT r.run_id,r.payload FROM (SELECT case_id,run_id,assessment_id,score "
            f"FROM assessments t{where} ORDER BY {order} LIMIT ? OFFSET ?) k "
            "JOIN assessments r USING(case_id,run_id,assessment_id) "
            "ORDER BY k.score DESC,k.run_id,k.assessment_id",
            [*args, query.limit, query.offset],
        )
    return (
        f"SELECT {columns} FROM {table} t{where} ORDER BY {order} LIMIT ? OFFSET ?",
        [*args, query.limit, query.offset],
    )


def page(db: Connection, query: Query) -> list[dict]:
    rows = []
    size = 0
    for row in db.execute(*statement(query)):
        item = dict(row)
        size += sum(len(v.encode()) for v in item.values() if isinstance(v, str))
        if size > 4 * 1024 * 1024:
            raise StoreError("page_bytes")
        if "payload" in item:
            item["result"] = json.loads(item.pop("payload"))
        rows.append(item)
    return rows


def summary(db: Connection, case_id: str) -> dict:
    counts = db.execute(
        "SELECT count(*) AS sources,coalesce(sum(accepted),0) AS events "
        "FROM sources WHERE case_id=?",
        (case_id,),
    ).fetchone()
    last = db.execute(
        "SELECT run_id,kind,finished,events,findings,incidents,assessments,anomalies "
        "FROM runs WHERE case_id=? AND status='COMPLETE' "
        "ORDER BY finished DESC,run_id DESC LIMIT 1",
        (case_id,),
    ).fetchone()
    return {**counts, "latest_complete_run": dict(last) if last else None}
