"""All-or-nothing detection on a single verified file."""

from dataclasses import dataclass
from pathlib import Path

from logsentinel.detection.config import DetectionConfig
from logsentinel.detection.models import SecurityFinding
from logsentinel.detection.rules import Detector
from logsentinel.detection.windows import IncompleteAnalysis, Observation
from logsentinel.events import SecurityEvent
from logsentinel.evidence import Limits
from logsentinel.ingestion import DEFAULT_LIMITS, ingest
from logsentinel.parsers import Format


@dataclass(frozen=True, slots=True)
class Analysis:
    sha256: str
    format: Format
    accepted: int
    rejected: int
    enabled_rules: tuple[str, ...]
    duplicates: int
    findings: tuple[SecurityFinding, ...]


def analyze(
    path: Path,
    *,
    config: DetectionConfig | None = None,
    fmt: Format | None = None,
    limits: Limits = DEFAULT_LIMITS,
) -> Analysis:
    """Publish only after all evidence checks and all enabled rules succeed."""
    cfg = config or DetectionConfig()
    rows: list[Observation] = []

    def stage(ordinal: int, event: SecurityEvent) -> None:
        if len(rows) >= cfg.max_events:
            raise IncompleteAnalysis("max_events")
        rows.append(Observation.capture(ordinal, event))

    try:
        summary = ingest(path, fmt=fmt, limits=limits, on_event=stage)
        if summary.rejected:
            raise IncompleteAnalysis("rejected_records", summary.accepted, summary.rejected)
        # With zero rejected records, every physical ordinal must occur once,
        # in input order. Equal counts alone cannot establish full delivery.
        if len(rows) != summary.accepted or any(
            item.ordinal != index for index, item in enumerate(rows, start=1)
        ):
            raise IncompleteAnalysis("partial_replay")
        rows.sort(key=lambda item: (item.timestamp, item.ordinal), reverse=True)
        detector = Detector(cfg, summary.sha256)
        previous = None
        seen = set()
        duplicates = 0
        while rows:
            event = rows.pop()
            if event.timestamp != previous:
                seen.clear()
                previous = event.timestamp
            signature = (event.action, event.outcome, event.source_ip, event.user, event.host)
            if signature in seen:
                duplicates += 1
                continue
            seen.add(signature)
            detector.process(event)
        return Analysis(
            summary.sha256,
            summary.format,
            summary.accepted,
            summary.rejected,
            cfg.enabled,
            duplicates,
            tuple(detector.findings),
        )
    except MemoryError:
        raise IncompleteAnalysis("memory_exhausted") from None
    finally:
        rows.clear()
