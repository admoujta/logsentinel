"""Coordinate case changes and a separate best-effort failure audit after rollback."""

import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager, suppress
from pathlib import Path

from logsentinel.detection.windows import IncompleteAnalysis
from logsentinel.evidence import IngestionError
from logsentinel.investigations.models import (
    ACTOR,
    IDENTITY,
    TRANSITIONS,
    Details,
    Investigation,
    Status,
)
from logsentinel.storage import repositories as repo
from logsentinel.storage.connection import StoreError, connect, transaction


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
        self, case_id: str, action: str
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
                    repo.audit(db, case_id, self.actor, action, "FAILED")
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
