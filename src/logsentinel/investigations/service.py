"""Coordinate case changes and a separate best-effort failure audit after rollback."""

import json
import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager, suppress
from pathlib import Path

from logsentinel.detection.windows import IncompleteAnalysis
from logsentinel.evidence import IngestionError
from logsentinel.investigations import analysis
from logsentinel.investigations.models import (
    ACTOR,
    IDENTITY,
    TRANSITIONS,
    Attempt,
    Details,
    Investigation,
    Status,
)
from logsentinel.ml.config import MLConfig
from logsentinel.risk.config import RiskConfig
from logsentinel.storage import repositories as repo
from logsentinel.storage import results
from logsentinel.storage.connection import StoreError, connect, transaction
from logsentinel.storage.queries import Query, page, summary


class Cases:
    def __init__(self, path: Path, actor: str = "local"):
        self.path = path
        self.actor = ACTOR.validate_python(actor)

    def create(self, details: Details) -> Investigation:
        with connect(self.path) as db, transaction(db):
            case = repo.create(db, details)
            repo.audit(db, case.case_id, self.actor, "create")
            return case

    def show(self, case_id: str) -> Investigation:
        with connect(self.path) as db:
            return repo.lookup(db, IDENTITY.validate_python(case_id))

    @contextmanager
    def _change(
        self, case_id: str, action: str, run: Attempt | None = None
    ) -> Iterator[tuple[sqlite3.Connection, Investigation]]:
        IDENTITY.validate_python(case_id)
        with connect(self.path) as db:
            try:
                with transaction(db):
                    case = repo.lookup(db, case_id)
                    if action not in ("transition", "export") and case.status in (
                        "RESOLVED",
                        "CLOSED",
                    ):
                        raise StoreError("case_inactive")
                    yield db, case
            except (Exception, KeyboardInterrupt) as exc:
                with suppress(sqlite3.Error, StoreError, MemoryError), transaction(db):
                    if run:
                        results.attempt(db, run)
                    repo.audit(
                        db, case_id, self.actor, action, "FAILED", run.run_id if run else None
                    )
                if isinstance(exc, (IngestionError, IncompleteAnalysis)):
                    raise StoreError(str(exc)) from None
                raise

    def update(self, case_id: str, **changes) -> Investigation:
        with self._change(case_id, "update") as (db, case):
            data = Details.model_validate(
                case.model_dump(include=set(Details.model_fields)) | changes
            )
            changed = repo.update(db, case_id, data)
            repo.audit(db, case_id, self.actor, "update")
            return changed

    def transition(self, case_id: str, state: Status) -> Investigation:
        with self._change(case_id, "transition") as (db, case):
            if state not in TRANSITIONS[case.status]:
                raise StoreError("invalid_transition")
            changed = repo.transition(db, case_id, state, self.actor)
            repo.audit(db, case_id, self.actor, f"{case.status}/{state}")
            return changed

    def import_source(self, case_id: str, path: Path) -> dict:
        with self._change(case_id, "import") as (db, _):
            info = repo.register(db, case_id, path)
            repo.audit(
                db,
                case_id,
                self.actor,
                "import",
                "DUPLICATE" if info["duplicate"] else "OK",
                digest=info["digest"],
            )
            return info

    def analyze(self, case_id: str, config: RiskConfig | None = None) -> dict:
        policy = config or RiskConfig()
        run = analysis.new_run(case_id, policy)
        with self._change(case_id, "analyze", run) as (db, _):
            info = analysis.execute(db, run, policy)
            repo.audit(db, case_id, self.actor, "analyze", run_id=run.run_id)
            return info

    def analyze_ml(
        self,
        case_id: str,
        train: tuple[Path, ...],
        calibration: tuple[Path, ...] = (),
        config: MLConfig | None = None,
    ) -> dict:
        policy = config or MLConfig()
        run = analysis.new_run(case_id, policy)
        with self._change(case_id, "ml", run) as (db, _):
            info = analysis.execute(db, run, policy, train, calibration)
            repo.audit(db, case_id, self.actor, "ml", run_id=run.run_id)
            return info

    def search(self, query: Query) -> list[dict]:
        with connect(self.path) as db, transaction(db, write=False):
            if query.case_id:
                repo.lookup(db, query.case_id)
            return page(db, query)

    def export(self, case_id: str) -> dict:
        with self._change(case_id, "export") as (db, case):
            data = case.model_dump(
                include={"case_id", "status", "priority", "created", "modified", "closed"}
            )
            data.update(summary(db, case_id))
            if len(json.dumps(data)) > 8192:
                raise StoreError("export_limit")
            repo.audit(db, case_id, self.actor, "export")
            return data
