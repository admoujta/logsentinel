"""Keep every input open until fitting, inference and rule review finish."""

from collections.abc import Iterable, Iterator
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass
from itertools import islice
from pathlib import Path

from logsentinel.detection.windows import IncompleteAnalysis, Observation
from logsentinel.events import SecurityEvent
from logsentinel.evidence import IngestionError, Limits, evidence, verify_binding
from logsentinel.ingestion import DEFAULT_LIMITS, ingest
from logsentinel.ml.config import MLConfig
from logsentinel.ml.features import Row, bucket
from logsentinel.ml.models import Source


@dataclass(slots=True)
class Partition:
    sources: tuple[Source, ...]
    rows: list[Row]


def _read(path: Path, digest: str, limits: Limits, remaining: int) -> tuple[Source, list[Row]]:
    records: list[Row] = []
    seen = set()
    delivered = 0
    contiguous = True

    def stage(n: int, event: SecurityEvent) -> None:
        nonlocal delivered, contiguous
        delivered += 1
        if delivered > remaining:
            raise IncompleteAnalysis("max_events")
        # A rejected record also leaves a gap. Check the scan result first.
        if n != delivered:
            contiguous = False
            return
        o = Observation.capture(n, event)
        key = (o.timestamp, o.action, o.outcome, o.source_ip, o.user, o.host)
        if key not in seen:
            records.append((digest, o))
            seen.add(key)

    summary = ingest(path, limits=limits, on_event=stage)
    if summary.sha256 != digest:
        raise IngestionError("source_changed")
    if summary.rejected:
        raise IncompleteAnalysis("rejected_records")
    if not contiguous or not delivered or delivered != summary.accepted:
        raise IncompleteAnalysis("partial_replay")
    return Source(
        sha256=digest,
        format=summary.format.value,
        records=delivered,
        duplicates=delivered - len(records),
    ), records


def _split(train: Partition, calibration: Partition, case: Partition, cfg: MLConfig) -> None:
    def stamp(row: Row):
        return bucket(row[1].timestamp, cfg.window_minutes)

    if not calibration.sources:
        times = sorted({stamp(row) for row in train.rows})
        if len(times) < 2:
            raise IncompleteAnalysis("insufficient_training")
        cutoff = times[len(times) * 4 // 5]
        calibration.rows = [r for r in train.rows if stamp(r) >= cutoff]
        train.rows = [r for r in train.rows if stamp(r) < cutoff]

    # Bucketing is monotone in UTC. Only the boundaries need rounding.
    def timestamp(row: Row):
        return row[1].timestamp

    if any(
        stamp(max(early.rows, key=timestamp)) >= stamp(min(late.rows, key=timestamp))
        for early, late in ((train, calibration), (calibration, case))
    ):
        raise IncompleteAnalysis("temporal_overlap")


@contextmanager
def verified(
    train: Iterable[Path], calibration: Iterable[Path], case: Iterable[Path], cfg: MLConfig
) -> Iterator[tuple[Partition, Partition, Partition, tuple[Path, ...], int]]:
    with ExitStack() as stack:
        opened = []
        roles = {}
        remaining_bytes = cfg.max_bytes
        remaining_events = cfg.max_events
        parts = []
        inputs = []
        for role, paths in enumerate((train, calibration, case)):
            rows = []
            sources = {}
            for path in islice(paths, cfg.max_files + 1):
                if len(opened) >= cfg.max_files:
                    raise IncompleteAnalysis("max_files")
                if not remaining_bytes:
                    raise IncompleteAnalysis("max_bytes")
                limits = Limits(file_bytes=min(DEFAULT_LIMITS.file_bytes, remaining_bytes))
                src = stack.enter_context(evidence(path, limits))
                opened.append((path, src))
                remaining_bytes -= src.size
                digest = src.sha256
                if roles.setdefault(digest, role) != role:
                    raise IncompleteAnalysis("evidence_overlap")
                info, observations = _read(path, digest, limits, remaining_events)
                remaining_events -= info.records
                if digest in sources:
                    if sources[digest] != info:
                        raise IncompleteAnalysis("conflicting_analysis")
                else:
                    if role == 2:
                        inputs.append(path)
                    sources[digest] = info
                    rows.extend(observations)
                # The suspended generator must not retain the last file during inference.
                del observations
            if role != 1 and not sources:
                raise IncompleteAnalysis("input_count")
            parts.append(Partition(tuple(sources[d] for d in sorted(sources)), rows))
        training, development, investigation = parts
        _split(training, development, investigation, cfg)
        yield training, development, investigation, tuple(inputs), len(opened) - len(roles)
        for _, src in opened:
            for _ in src.chunks:
                pass
    for path, src in opened:
        verify_binding(path, src)
