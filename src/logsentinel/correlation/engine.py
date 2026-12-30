"""Publish a case only after every input passes analysis and final verification."""

from collections.abc import Callable, Iterable, Mapping
from contextlib import ExitStack
from dataclasses import dataclass
from itertools import islice
from pathlib import Path

from logsentinel.correlation.config import CorrelationConfig
from logsentinel.correlation.models import SecurityIncident
from logsentinel.correlation.strategies import _group
from logsentinel.detection.config import DetectionConfig
from logsentinel.detection.engine import Analysis, analyze
from logsentinel.detection.windows import IncompleteAnalysis
from logsentinel.evidence import IngestionError, Limits, evidence, verify_binding
from logsentinel.ingestion import DEFAULT_LIMITS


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
    return _verified_case(paths, config, lambda case, _: case)


def _verified_case[T](
    paths: Iterable[Path],
    config: CorrelationConfig | None,
    prepare: Callable[[CorrelationResult, Mapping[str, Analysis]], T],
) -> T:
    """Keep derived work private until the final descriptor and binding checks pass."""
    try:
        cfg = config or CorrelationConfig()
        paths = tuple(islice(paths, cfg.max_files + 1))
        if not 1 <= len(paths) <= cfg.max_files:
            raise IncompleteAnalysis("input_count")
        with ExitStack() as stack:
            sources = []
            analyses: dict[str, Analysis] = {}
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
                if source.sha256 in analyses:
                    previous = analyses[source.sha256]
                    if previous.format != result.format:
                        raise IncompleteAnalysis("conflicting_format")
                    if previous != result:
                        raise IncompleteAnalysis("conflicting_analysis")
                    continue
                analyses[source.sha256] = result
                events += result.accepted

            grouped = _group(
                (f for source_result in analyses.values() for f in source_result.findings), cfg
            )
            case = CorrelationResult(
                tuple(sorted(analyses)),
                len(paths) - len(analyses),
                events,
                len(grouped.uncorrelated_ids) + sum(len(i.timeline) for i in grouped.incidents),
                grouped.incidents,
                grouped.uncorrelated_ids,
                grouped.comparisons,
            )
            prepared = prepare(case, analyses)
            # Keep descriptors open throughout grouping and preparation. ExitStack
            # also rechecks identities and path bindings before publication.
            for source in sources:
                for _ in source.chunks:
                    pass
        # One descriptor may have closed while another was still being checked.
        # Sweep the original bindings again. This is still a sequential check.
        for path, source in zip(paths, sources, strict=True):
            verify_binding(path, source)
        return prepared
    except MemoryError:
        raise IncompleteAnalysis("memory_exhausted") from None
