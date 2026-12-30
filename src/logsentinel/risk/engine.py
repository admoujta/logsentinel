"""Prioritize the complete partition of verified findings exactly once."""

from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from functools import lru_cache, partial
from pathlib import Path

from logsentinel.correlation.engine import CorrelationResult, _verified_case
from logsentinel.correlation.models import EvidenceReference, SecurityIncident
from logsentinel.detection.engine import Analysis
from logsentinel.detection.models import SecurityFinding
from logsentinel.detection.windows import IncompleteAnalysis
from logsentinel.risk.config import RiskConfig
from logsentinel.risk.factors import _evaluate, _signals
from logsentinel.risk.models import RiskAssessment


@dataclass(frozen=True, slots=True)
class RiskResult:
    evidence_digests: tuple[str, ...]
    formats: tuple[str, ...]
    repeated_imports: int
    events: int
    total_findings: int
    incident_count: int
    uncorrelated_findings: int
    policy_id: str
    assessments: tuple[RiskAssessment, ...]


def _prioritize(
    case: CorrelationResult, analyses: Mapping[str, Analysis], policy: RiskConfig
) -> RiskResult:
    if len(case.incidents) + len(case.uncorrelated_ids) > policy.max_assessments:
        raise IncompleteAnalysis("max_assessments")
    remaining = {f.finding_id: f for a in analyses.values() for f in a.findings}
    policy_id = policy.policy_id
    assets = frozenset(policy.critical_assets)
    accounts = frozenset(policy.sensitive_accounts)
    # Share only immutable breakdowns within this run. Keys contain no labels or IDs.
    evaluate = lru_cache(maxsize=256)(partial(_evaluate, policy))
    ranked = []

    def add(subject: SecurityIncident | SecurityFinding) -> None:
        if isinstance(subject, SecurityIncident):
            members = subject.timeline
            subject_id = subject.incident_id
            kind = "incident"
            references = subject.references
        else:
            members = (subject,)
            subject_id = subject.finding_id
            kind = "finding"
            references = tuple(
                EvidenceReference(sha256=subject.evidence_sha256, ordinal=n)
                for n in sorted(subject.record_references)
            )
        for member in members:
            if remaining.pop(member.finding_id, None) != member:
                raise IncompleteAnalysis("invalid_partition")
        factors, missing = evaluate(_signals(members, assets, accounts))
        ranked.append(
            RiskAssessment(
                policy_id=policy_id,
                subject_type=kind,
                subject_id=subject_id,
                finding_ids=tuple(f.finding_id for f in members),
                rule_ids=tuple(f.rule_id for f in members),
                severities=tuple(f.severity for f in members),
                factors=factors,
                thresholds=policy.thresholds,
                references=references,
                missing_context=missing,
                limitations=(
                    "Priority requires human review. Samples may overlap or omit observations.",
                    *subject.limitations,
                ),
                recommendations=subject.recommendations,
            )
        )

    for incident in case.incidents:
        add(incident)
    for uid in case.uncorrelated_ids:
        if uid not in remaining:
            raise IncompleteAnalysis("invalid_partition")
        add(remaining[uid])
    if remaining:
        raise IncompleteAnalysis("invalid_partition")
    ranked.sort(key=lambda item: (-item.score, item.subject_id))
    return RiskResult(
        case.evidence_digests,
        tuple(analyses[d].format.value for d in case.evidence_digests),
        case.repeated_imports,
        case.events,
        case.total_findings,
        len(case.incidents),
        len(case.uncorrelated_ids),
        policy_id,
        tuple(ranked),
    )


def assess(paths: Iterable[Path], *, config: RiskConfig | None = None) -> RiskResult:
    """Return a ranked case only after verification of every import."""
    policy = config or RiskConfig()
    return _verified_case(
        paths, policy.correlation, lambda case, analyses: _prioritize(case, analyses, policy)
    )
