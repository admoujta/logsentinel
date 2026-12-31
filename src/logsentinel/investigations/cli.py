"""Local database and investigation commands. No implicit persistence."""

import json
from collections.abc import Callable
from datetime import datetime
from pathlib import Path
from typing import Annotated

import typer

from logsentinel.evidence import IngestionError
from logsentinel.investigations.models import Details, Investigation
from logsentinel.investigations.service import Cases
from logsentinel.ml.config import load_config as ml_config
from logsentinel.risk.config import load_config as risk_config
from logsentinel.storage.connection import StoreError, backup, status
from logsentinel.storage.queries import VIEWS, Query

database = typer.Typer(no_args_is_help=True, help="Manage private local SQLite storage.")
case = typer.Typer(no_args_is_help=True, help="Manage investigations and review stored results.")
Database = Annotated[Path, typer.Option("--db", help="Local private database path.")]
Actor = Annotated[
    str, typer.Option("--actor", help="Audit label, 1–64 ASCII letters, digits or ._-")
]
Machine = Annotated[bool, typer.Option("--json", help="Sensitive structured output.")]
Config = Annotated[Path | None, typer.Option("--config", help="Local TOML policy file.")]
Since = Annotated[str | None, typer.Option(help="Inclusive ISO date-time with UTC offset.")]
Until = Annotated[str | None, typer.Option(help="Exclusive ISO date-time with UTC offset.")]
SAFE = (
    "schema",
    "integrity",
    "sqlite",
    "cases",
    "backup",
    "case_id",
    "run_id",
    "status",
    "priority",
    "kind",
    "events",
    "findings",
    "incidents",
    "assessments",
    "anomalies",
    "accepted",
    "rejected",
    "duplicate",
    "format",
    "verified",
    "entry",
    "at",
    "action",
    "outcome",
    "ordinal",
    "rule_id",
    "severity",
    "score",
    "classification",
    "experimental",
    "algorithm",
    "threshold",
    "last_observed",
    "occurred",
)


def _human(item: dict) -> str:
    fields = item.get("result", {}) | item
    if "ordinal" in item:
        # Action is evidence on an event, a fixed vocabulary on an audit entry.
        fields.pop("action", None)
    return "  ".join(
        f"{key}={json.dumps(fields[key], allow_nan=False)}" for key in SAFE if key in fields
    )


def respond(work: Callable, machine: bool) -> None:
    try:
        value = work()
        if isinstance(value, Investigation):
            value = value.model_dump()
        if machine:
            output = json.dumps(dict(data=value, complete=True), ensure_ascii=True, allow_nan=False)
        else:
            rows = value if isinstance(value, list) else [value]
            output = "\n".join([*map(_human, rows), f"Complete  |  {len(rows)} row(s)"])
        typer.echo(output)
        return
    except (StoreError, IngestionError) as exc:
        reason = str(exc)
    except (
        TypeError,
        ValueError,
        ArithmeticError,
        OSError,
        MemoryError,
        RuntimeError,
        KeyboardInterrupt,
    ):
        reason = "investigation_error"
    typer.echo(json.dumps(dict(complete=False, error=reason)), err=True)
    raise typer.Exit(1 if reason == "rejected_records" else 2)


@database.command("init")
def initialize(db: Database, machine: Machine = False):
    """Create or upgrade a local investigation database."""
    respond(lambda: status(db, initialize=True), machine)


@database.command("status")
def check(db: Database, machine: Machine = False):
    """Check schema, integrity and foreign keys."""
    respond(lambda: status(db), machine)


@database.command("backup")
def snapshot(
    db: Database, output: Annotated[Path, typer.Option("--output")], machine: Machine = False
):
    """Copy or restore a checked snapshot to a new private file."""

    def save():
        backup(db, output)
        return {"backup": "ok"}

    respond(save, machine)


@case.command("create")
def create(
    db: Database,
    title: Annotated[str, typer.Option("--title")],
    description: str = "",
    analyst: str | None = None,
    priority: str = "MEDIUM",
    actor: Actor = "local",
    machine: Machine = False,
):
    """Open a case with priority LOW, MEDIUM, HIGH or CRITICAL."""
    respond(
        lambda: Cases(db, actor).create(
            Details(title=title, description=description, analyst=analyst, priority=priority)
        ),
        machine,
    )


@case.command("show")
def show(case_id: str, db: Database, machine: Machine = False):
    """Retrieve one case. Use --json to include analyst notes."""
    respond(lambda: Cases(db).show(case_id), machine)


@case.command("update")
def update(
    case_id: str,
    db: Database,
    title: str | None = None,
    description: str | None = None,
    analyst: str | None = None,
    priority: str | None = None,
    actor: Actor = "local",
    machine: Machine = False,
):
    """Edit active case metadata. Pass an empty analyst label to unassign."""
    changes = dict(title=title, description=description, analyst=analyst, priority=priority)
    fields = {key: value for key, value in changes.items() if value is not None}
    if analyst == "":
        fields["analyst"] = None
    respond(lambda: Cases(db, actor).update(case_id, **fields), machine)


@case.command("status")
def transition(
    case_id: str,
    db: Database,
    state: Annotated[str, typer.Option("--status")],
    actor: Actor = "local",
    machine: Machine = False,
):
    """Move to IN_PROGRESS, RESOLVED or CLOSED. Reopen with IN_PROGRESS."""
    respond(lambda: Cases(db, actor).transition(case_id, state), machine)


@case.command("import")
def register(
    case_id: str,
    db: Database,
    path: Annotated[Path, typer.Option("--input")],
    actor: Actor = "local",
    machine: Machine = False,
):
    """Verify and import one evidence copy."""
    respond(lambda: Cases(db, actor).import_source(case_id, path), machine)


@case.command("analyze")
def analyze(
    case_id: str,
    db: Database,
    config: Config = None,
    actor: Actor = "local",
    machine: Machine = False,
):
    """Run deterministic detection, correlation and risk on all registered sources."""
    respond(
        lambda: Cases(db, actor).analyze(case_id, risk_config(config) if config else None), machine
    )


@case.command("ml")
def experiment(
    case_id: str,
    db: Database,
    train: Annotated[list[Path], typer.Option("--train-input")],
    calibration: Annotated[list[Path] | None, typer.Option("--calibration-input")] = None,
    config: Config = None,
    actor: Actor = "local",
    machine: Machine = False,
):
    """Opt in to experimental ML alongside the deterministic pipeline."""
    respond(
        lambda: Cases(db, actor).analyze_ml(
            case_id, tuple(train), tuple(calibration or ()), ml_config(config) if config else None
        ),
        machine,
    )


@case.command("export")
def export(case_id: str, db: Database, actor: Actor = "local"):
    """Prepare and audit a minimal JSON summary on stdout."""
    respond(lambda: Cases(db, actor).export(case_id), True)


def _time(value: str | None):
    return datetime.fromisoformat(value) if value is not None else None


@case.command("list")
def listing(
    db: Database,
    status: str | None = None,
    since: Since = None,
    until: Until = None,
    limit: int = 25,
    offset: int = 0,
    machine: Machine = False,
):
    """List cases, newest first."""
    respond(
        lambda: Cases(db).search(
            Query(
                view="cases",
                status=status,
                since=_time(since),
                until=_time(until),
                limit=limit,
                offset=offset,
            )
        ),
        machine,
    )


def _register(view: str) -> None:
    allowed = ", ".join("--" + f.replace("_", "-") for f in sorted(VIEWS[view][4]))
    dates = " Also accepts --since and --until." if VIEWS[view][2] else ""

    @case.command(view, help=f"Read stored {view}. Filters include {allowed}.{dates}")
    def retrieve(
        case_id: str,
        db: Database,
        run_id: str | None = None,
        digest: str | None = None,
        rule_id: str | None = None,
        severity: str | None = None,
        incident_id: str | None = None,
        level: str | None = None,
        min_score: int | None = None,
        max_score: int | None = None,
        since: Since = None,
        until: Until = None,
        limit: int = 25,
        offset: int = 0,
        machine: Machine = False,
    ):
        respond(
            lambda: Cases(db).search(
                Query(
                    view=view,
                    case_id=case_id,
                    run_id=run_id,
                    digest=digest,
                    rule_id=rule_id,
                    severity=severity,
                    incident_id=incident_id,
                    level=level,
                    min_score=min_score,
                    max_score=max_score,
                    since=_time(since),
                    until=_time(until),
                    limit=limit,
                    offset=offset,
                )
            ),
            machine,
        )


for _view in VIEWS:
    if _view != "cases":
        _register(_view)
