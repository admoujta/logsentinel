"""Rebind every input to registered content and keep all guards open through staging."""

import hashlib
from contextlib import ExitStack
from pathlib import Path
from sqlite3 import Connection
from time import perf_counter
from uuid import uuid4

from logsentinel.correlation.engine import _verified_case
from logsentinel.evidence import Limits, evidence, verify_binding
from logsentinel.investigations.models import Attempt
from logsentinel.ml import hybrid
from logsentinel.ml.config import MLConfig
from logsentinel.risk.config import RiskConfig
from logsentinel.risk.engine import _prioritize
from logsentinel.storage import repositories, results
from logsentinel.storage.migrations import StoreError, now


def new_run(case_id: str, policy: RiskConfig | MLConfig) -> Attempt:
    if isinstance(policy, RiskConfig):
        fingerprint = policy.policy_id
        kind = "rules"
    else:
        fingerprint = hashlib.sha256(
            (RiskConfig().policy_id + policy.model_dump_json()).encode()
        ).hexdigest()
        kind = "ml"
    return Attempt(
        case_id=case_id, run_id=uuid4().hex, kind=kind, config_id=fingerprint, started=now()
    )


def check_root(root: Path | None, paths: tuple[Path, ...]) -> None:
    # Check the actual manifest inside the same transaction as replay.
    # evidence() independently refuses links in every path component.
    if root is not None and any(".." in p.parts or not p.is_relative_to(root) for p in paths):
        raise StoreError("outside_root")


def execute(
    db: Connection,
    run: Attempt,
    policy: RiskConfig | MLConfig,
    actor: str,
    train: tuple[Path, ...] = (),
    calibration: tuple[Path, ...] = (),
    *,
    root: Path | None = None,
) -> dict:
    start = perf_counter()
    risk_policy = policy if isinstance(policy, RiskConfig) else RiskConfig()
    limits = risk_policy.correlation
    manifest = results.sources(db, run.case_id, limits.max_files)
    paths = tuple(Path(row["locator"]) for row in manifest)
    check_root(root, paths + train + calibration)
    total = sum(row["bytes"] for row in manifest)
    if (
        total > limits.max_total_bytes
        or sum(row["accepted"] for row in manifest) > limits.max_total_events
    ):
        raise StoreError("total_workload")

    def collect(case, analyses):
        for row in manifest:
            a = analyses.get(row["digest"])
            if a is None or (a.accepted, a.format.value) != (row["accepted"], row["format"]):
                raise StoreError("source_changed")
        risk = _prioritize(case, analyses, risk_policy)
        findings = tuple(f for a in analyses.values() for f in a.findings)
        return findings, case.incidents, risk

    historical = train + calibration
    ml = None
    with ExitStack() as stack:
        if isinstance(policy, MLConfig):
            if len(historical) + len(paths) > policy.max_files:
                raise StoreError("max_files")
            remaining = policy.max_bytes
        else:
            remaining = limits.max_total_bytes
        opened = []
        for path in paths + historical:
            if remaining <= 0:
                raise StoreError("total_workload")
            guard = stack.enter_context(
                evidence(path, Limits(file_bytes=min(remaining, Limits().file_bytes)))
            )
            remaining -= guard.size
            opened.append((path, guard))
        for row, (_, guard) in zip(manifest, opened[: len(paths)], strict=True):
            if guard.sha256 != row["digest"] or guard.size != row["bytes"]:
                raise StoreError("source_changed")
        findings, incidents, risk = _verified_case(paths, limits, collect)
        if isinstance(policy, MLConfig):
            ml = hybrid.analyze(train, paths, calibration=calibration, config=policy)
            if ml.risk != risk or ml.findings != tuple(
                sorted(findings, key=lambda f: f.finding_id)
            ):
                raise StoreError("analysis_mismatch")
            for entries, guards in (
                (ml.model.training, opened[len(paths) : len(paths) + len(train)]),
                (ml.model.calibration, opened[len(paths) + len(train) :]),
            ):
                if {s.sha256 for s in entries} != {g.sha256 for _, g in guards}:
                    raise StoreError("history_changed")
        computed = perf_counter()
        counts = results.persist(db, run, findings, incidents, risk, ml)
        # Both rows are provisional until every input guard exits and COMMIT succeeds.
        results.complete(db, run, counts)
        repositories.audit(db, run.case_id, actor, "ml" if ml else "analyze", run_id=run.run_id)
        inserted = perf_counter()
        for _, guard in opened:
            for _ in guard.chunks:
                pass
    for path, guard in opened:
        verify_binding(path, guard)
    return dict(
        run_id=run.run_id,
        **counts,
        analysis_seconds=computed - start,
        insertion_seconds=inserted - computed,
        verification_seconds=perf_counter() - inserted,
    )
