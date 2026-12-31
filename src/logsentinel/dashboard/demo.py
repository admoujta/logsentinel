"""Seed private, synthetic investigations using only the public analysis services."""

import json
import os
import sqlite3
from datetime import UTC, datetime, timedelta
from pathlib import Path
from random import Random
from typing import Annotated

import typer

from logsentinel.dashboard.launcher import available
from logsentinel.evidence import IngestionError, _parent, new_file
from logsentinel.investigations.models import Details
from logsentinel.investigations.service import Cases
from logsentinel.storage.connection import StoreError, status
from logsentinel.synthetic import generate

PRIMARY = "Meridian access review"
ACTOR = "synthetic.demo"


def activity(path: Path, day: int, start: int) -> None:
    rng = Random(81 + day + start)
    with new_file(path) as stream:
        for slot in range(start, start + 24):
            at = datetime(2026, 3, day, tzinfo=UTC) + timedelta(minutes=30 * slot)

            def emit(n, action, result="unknown", user=None, *, at=at, slot=slot):
                row = dict(
                    timestamp=(at + timedelta(seconds=n)).isoformat(),
                    host="demo-edge",
                    action=action,
                    outcome=result,
                    user=user,
                    source_ip=f"192.0.2.{slot + 1}",
                )
                stream.write((json.dumps(row) + "\n").encode())

            for n in range(rng.randrange(24, 124) + (210 if slot in (8, 27, 40) else 0)):
                emit(n, "firewall_allow")
            if slot % 4 == 1:
                for n in range(20):
                    emit(400 + n, "firewall_deny")
            if slot % 5 == 0:
                for n in range(5):
                    emit(500 + n, "login", "failure", f"demo-{n}")
            if slot % 3:
                action = "login" if slot % 2 else "ssh_password"
                for n in range(5):
                    emit(600 + n, action, "failure", "demo-ops")
                if slot % 7:
                    emit(610, action, "success", "demo-ops")


def seed(folder: Path, ml: bool = False) -> None:
    if ml and not available("sklearn", "numpy"):
        raise StoreError("ml_unavailable")
    with _parent(folder) as parent:
        os.mkdir(folder.name, 0o700, dir_fd=parent)
    path = folder / "demo.db"
    status(path, initialize=True)
    svc = Cases(path, ACTOR)
    for day, title in enumerate(("Edge policy review", "Night shift triage", PRIMARY), 16):
        cid = svc.create(
            Details(title=title, description="Synthetic training scenario", priority="HIGH")
        ).case_id
        svc.transition(cid, "IN_PROGRESS")
        for start in (0, 24):
            source = folder / f"edge-{day}-{start}.jsonl"
            activity(source, day, start)
            svc.import_source(cid, source)
        svc.analyze(cid)
        if ml and title == PRIMARY:
            history = folder / "baseline.jsonl"
            generate(history, 12000, seed=81)
            svc.analyze_ml(cid, (history,))


def demo(
    directory: Annotated[Path, typer.Option("--directory")],
    with_ml: Annotated[bool, typer.Option("--with-ml")] = False,
):
    """Create synthetic investigations in a NEW private directory."""
    try:
        seed(directory.absolute(), with_ml)
    except (
        OSError,
        StoreError,
        IngestionError,
        sqlite3.Error,
        ValueError,
        ImportError,
        MemoryError,
    ):
        typer.echo("Demo incomplete. Check dependencies and use a fresh directory.", err=True)
        raise typer.Exit(2) from None
    typer.echo("Synthetic investigations ready in demo.db. Launch with --demo.")
