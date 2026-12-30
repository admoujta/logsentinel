"""Offline validation and streaming delivery of normalized security events."""

from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path

from logsentinel.events import SecurityEvent
from logsentinel.evidence import IngestionError, Limits, evidence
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


def ingest(
    path: Path,
    *,
    fmt: Format | None = None,
    limits: Limits = DEFAULT_LIMITS,
    on_event: Callable[[int, SecurityEvent], None] | None = None,
) -> Summary:
    """Validate a complete source. Discard provisional callback results on failure."""
    fmt = fmt or Format.infer(path)
    reasons: Counter[str] = Counter()
    skipped: Counter[str] = Counter()
    with evidence(path, limits) as source:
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
            summary.accepted += 1
            if on_event is not None:
                on_event(ordinal, parsed.event)
    if summary.accepted + summary.rejected == 0:
        raise IngestionError("empty_source")
    summary.reasons = dict(reasons)
    summary.skipped_fields = dict(skipped)
    return summary
