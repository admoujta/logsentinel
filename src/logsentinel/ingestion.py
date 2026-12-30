"""Offline validation and streaming delivery of normalized security events."""

from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path

from logsentinel.events import SecurityEvent
from logsentinel.evidence import Evidence, IngestionError, Limits, evidence
from logsentinel.framing import json_records, lines
from logsentinel.parsers import Format, RecordError, csv_header, parse_record

MAX_EXAMPLES = 20
DEFAULT_LIMITS = Limits()


@dataclass(frozen=True)
class Rejection:
    ordinal: int
    code: str


@dataclass
class Summary:
    format: Format
    sha256: str
    size_bytes: int
    accepted: int = 0
    rejected: int = 0
    reasons: dict[str, int] = field(default_factory=dict)
    examples: list[Rejection] = field(default_factory=list)
    skipped_fields: dict[str, int] = field(default_factory=dict)
    outcomes: dict[str, int] = field(default_factory=dict)


def ingest(
    path: Path,
    *,
    fmt: Format | None = None,
    limits: Limits = DEFAULT_LIMITS,
    on_event: Callable[[int, SecurityEvent], None] | None = None,
) -> Summary:
    """Verify the entire scan before replay. Only a normal return indicates completion."""
    fmt = fmt or Format.infer(path)
    with evidence(path, limits) as source:
        summary = _scan(source, fmt, limits)
    if on_event is not None:
        # Never pass unverified bytes to an external consumer. Reuse the verified
        # block digests to bound memory without storing a plaintext copy.
        with evidence(path, limits, replay_of=source) as replay:
            _scan(replay, fmt, limits, on_event)
    return summary


def _scan(
    source: Evidence,
    fmt: Format,
    limits: Limits,
    on_event: Callable[[int, SecurityEvent], None] | None = None,
) -> Summary:
    reasons: Counter[str] = Counter()
    skipped: Counter[str] = Counter()
    outcomes: Counter[str] = Counter()
    summary = Summary(fmt, source.sha256, source.size)
    source_id = f"sha256:{source.sha256}"
    frame = json_records if fmt == Format.JSON else lines
    records = frame(source.chunks, limits.record_bytes)
    header = ()
    if fmt == Format.CSV:
        try:
            header = csv_header(next(records))
        except StopIteration:
            raise IngestionError("empty_source") from None
    for ordinal, raw in enumerate(records, start=1):
        try:
            parsed = parse_record(raw, fmt, source_id, ordinal, header)
        except RecordError as exc:
            summary.rejected += 1
            reasons[str(exc)] += 1
            if len(summary.examples) < MAX_EXAMPLES:
                summary.examples.append(Rejection(ordinal, str(exc)))
            continue
        skipped.update(parsed.skipped)
        outcomes[parsed.event.outcome] += 1
        summary.accepted += 1
        if on_event is not None:
            on_event(ordinal, parsed.event)
    if summary.accepted + summary.rejected == 0:
        raise IngestionError("empty_source")
    summary.outcomes = dict(outcomes)
    summary.reasons = dict(reasons)
    summary.skipped_fields = dict(skipped)
    return summary
