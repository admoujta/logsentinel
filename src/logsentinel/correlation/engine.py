"""Publish a case only after every input passes analysis and final verification."""

from collections.abc import Iterable
from contextlib import ExitStack
from dataclasses import dataclass
from itertools import islice
from pathlib import Path

from logsentinel.correlation.config import CorrelationConfig
from logsentinel.correlation.models import SecurityIncident
from logsentinel.correlation.strategies import _group
from logsentinel.detection.config import DetectionConfig
from logsentinel.detection.engine import analyze
from logsentinel.detection.windows import IncompleteAnalysis
from logsentinel.evidence import IngestionError, Limits, evidence, verify_binding
from logsentinel.ingestion import DEFAULT_LIMITS
from logsentinel.parsers import Format


@dataclass(frozen=True, slots=True)
class CorrelationResult:
    evidence_digests: tuple[str, ...]
    repeated_imports: int
    events: int
    total_findings: int
    incidents: tuple[SecurityIncident, ...]
    uncorrelated_ids: tuple[str, ...]
    comparisons: int


def correlate(
    paths: Iterable[Path], *, config: CorrelationConfig | None = None
) -> CorrelationResult:
    """Analyze every import, including copies. Only unique evidence contributes leads."""
    try:
        cfg = config or CorrelationConfig()
        paths = tuple(islice(paths, cfg.max_files + 1))
        if not 1 <= len(paths) <= cfg.max_files:
            raise IncompleteAnalysis("input_count")
        with ExitStack() as stack:
            sources = []
            formats: dict[str, Format] = {}
            findings = []
            events = 0
            remaining_bytes = cfg.max_total_bytes
            remaining_events = cfg.max_total_events
            remaining_findings = cfg.max_total_findings
            defaults = DetectionConfig()
            for path in paths:
                if not remaining_bytes or not remaining_events:
                    raise IncompleteAnalysis("total_workload")
                limits = Limits(file_bytes=min(DEFAULT_LIMITS.file_bytes, remaining_bytes))
                source = stack.enter_context(evidence(path, limits))
                sources.append(source)
                remaining_bytes -= source.size
                rules = DetectionConfig(
                    max_events=min(defaults.max_events, remaining_events),
                    max_findings=max(1, min(defaults.max_findings, remaining_findings)),
                )
                result = analyze(path, config=rules, limits=limits)
                if result.sha256 != source.sha256:
                    raise IngestionError("source_changed")
                if result.rejected or result.accepted < 1:
                    raise IncompleteAnalysis("incomplete_source")
                if any(
                    f.evidence_sha256 != source.sha256 or max(f.record_references) > result.accepted
                    for f in result.findings
                ):
                    raise IncompleteAnalysis("invalid_provenance")
                remaining_events -= result.accepted
                remaining_findings -= len(result.findings)
                if remaining_findings < 0:
                    raise IncompleteAnalysis("max_total_findings")
                if source.sha256 in formats:
                    if formats[source.sha256] != result.format:
                        raise IncompleteAnalysis("conflicting_format")
                    continue
                formats[source.sha256] = result.format
                events += result.accepted
                findings.extend(result.findings)

            grouped = _group(findings, cfg)
            # Keep the original descriptors open throughout grouping. ExitStack
            # also rechecks identities and path bindings before publication.
            for source in sources:
                for _ in source.chunks:
                    pass
        # One descriptor may have closed while another was still being checked.
        # Sweep the original bindings again. This is still a sequential check.
        for path, source in zip(paths, sources, strict=True):
            verify_binding(path, source)
        return CorrelationResult(
            tuple(sorted(formats)),
            len(paths) - len(formats),
            events,
            len(findings),
            grouped.incidents,
            grouped.uncorrelated_ids,
            grouped.comparisons,
        )
    except MemoryError:
        raise IncompleteAnalysis("memory_exhausted") from None
