"""Private grouping for verified findings and controlled evaluation fixtures."""

from collections import defaultdict, deque
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import timedelta
from itertools import combinations, groupby

from logsentinel.correlation.config import CorrelationConfig
from logsentinel.correlation.models import Link, SecurityIncident, Strategy, order
from logsentinel.detection.models import SecurityFinding
from logsentinel.detection.windows import IncompleteAnalysis

type Key = tuple[str, str, str | None, str | None]


@dataclass(frozen=True, slots=True)
class Groups:
    incidents: tuple[SecurityIncident, ...]
    uncorrelated_ids: tuple[str, ...]
    comparisons: int


def _context(f: SecurityFinding, cfg: CorrelationConfig) -> Key | None:
    if (
        not cfg.enabled_strategies
        or f.rule_id in ("LS-002", "LS-006")
        or len(f.usernames) != 1
        or len(f.hosts) != 1
    ):
        return None
    ip = None
    if cfg.required_context == "ip_user_host":
        if len(f.source_ips) != 1:
            return None
        ip = str(f.source_ips[0])
    scope = None if "LC-006" in cfg.enabled_strategies else f.evidence_sha256
    return f.usernames[0], f.hosts[0], ip, scope


def _link(left: SecurityFinding, right: SecurityFinding, cfg: CorrelationConfig) -> Link:
    codes: list[Strategy] = ["LC-001", "LC-003", "LC-004", "LC-005"]
    reason = "Exact account and host"
    if (
        "LC-002" in cfg.enabled_strategies
        and len(left.source_ips) == 1
        and left.source_ips == right.source_ips
    ):
        codes.append("LC-002")
        reason += (
            " and source IP" if cfg.required_context == "ip_user_host" else " (optional IP matched)"
        )
    elif cfg.required_context == "user_host":
        reason += " (IP optional)"
    if left.evidence_sha256 != right.evidence_sha256:
        codes.append("LC-006")
        reason += " across distinct digests"
    if left.rule_id == "LS-003":
        reason += ". Both rules reference the same successful record."
    else:
        gap = (right.last_observed - left.last_observed).total_seconds()
        seconds = f"{gap:.6f}".rstrip("0").rstrip(".")
        reason += f". Latest compatible burst precedes success by {seconds}s"
        reason += f" (limit {cfg.window_seconds}s)."
        if left.rule_id == "LS-005":
            reason += " LS-003 corroborates every SSH burst record."
        if not gap:
            reason += " Physical order breaks the tie."
    return Link(
        left=left.finding_id, right=right.finding_id, strategies=tuple(sorted(codes)), reason=reason
    )


def _compatible(failure: SecurityFinding, success: SecurityFinding) -> bool:
    same_file = failure.evidence_sha256 == success.evidence_sha256
    if failure.last_observed == success.last_observed and not same_file:
        return False
    # SSH bursts can mix users or omit account labels. Require the whole burst
    # to be attested by the single-account recovery in this very file.
    if failure.rule_id == "LS-005":
        return (
            same_file
            and success.rule_id == "LS-003"
            and failure.observed_count == len(failure.record_references)
            and set(failure.record_references) <= set(success.record_references[:-1])
        )
    if same_file and success.rule_id == "LS-003":
        # Phase 3's default sample includes the first failure. Equal clock
        # ticks can span a consumed sequence and a new one in physical order.
        return (failure.last_observed, failure.record_references[-1]) >= (
            success.first_observed,
            success.record_references[0],
        )
    return True


def _unique(findings: Iterable[SecurityFinding], cfg: CorrelationConfig) -> list[SecurityFinding]:
    seen: dict[str, SecurityFinding] = {}
    for index, finding in enumerate(findings, 1):
        if index > cfg.max_total_findings:
            raise IncompleteAnalysis("max_total_findings")
        if seen.setdefault(finding.finding_id, finding) != finding:
            raise IncompleteAnalysis("conflicting_finding")
    return sorted(seen.values(), key=order)


def _group(findings: Iterable[SecurityFinding], cfg: CorrelationConfig) -> Groups:
    """Bundle same-record successes, then assign at most one compatible prior burst."""
    ordered = _unique(findings, cfg)
    pending: dict[Key, deque[SecurityFinding]] = defaultdict(deque)
    empty: deque[SecurityFinding] = deque()
    remaining = dict.fromkeys(f.finding_id for f in ordered)
    incidents = []
    window = timedelta(seconds=cfg.window_seconds)
    duration = timedelta(seconds=cfg.max_duration_seconds)
    comparisons = 0

    def charge() -> None:
        nonlocal comparisons
        if comparisons >= cfg.max_candidate_comparisons:
            raise IncompleteAnalysis("max_candidate_comparisons")
        comparisons += 1

    eligible = ((context, f) for f in ordered if (context := _context(f, cfg)) is not None)
    # A trigger is a physical record, never an embedded record number.
    for (key, _), batch in groupby(eligible, lambda pair: (pair[0], order(pair[1])[:3])):
        members = tuple(f for _, f in batch)
        success = members[0]
        if success.rule_id in ("LS-001", "LS-005"):
            pending[key].append(success)
            continue
        # Only a failure can be a predecessor. Expire lazily on lookup.
        queue = pending.get(key, empty)
        while queue and success.last_observed - queue[0].last_observed > window:
            queue.popleft()
        if len(members) > 1:
            charge()
        if success.last_observed - success.first_observed > duration:
            continue
        for offset, burst in enumerate(reversed(queue), 1):
            charge()
            if success.last_observed - burst.first_observed <= duration and _compatible(
                burst, success
            ):
                if len(members) > 1:
                    # The second success is the same physical record. The time,
                    # context and verified recovery support both links.
                    charge()
                members = (burst, *members)
                del queue[-offset]
                break
        if len(members) < 2:
            continue
        if len(members) > cfg.max_findings_per_incident:
            raise IncompleteAnalysis("max_findings_per_incident")
        if len(incidents) >= cfg.max_incidents:
            raise IncompleteAnalysis("max_incidents")
        item = SecurityIncident(
            timeline=members, links=tuple(_link(a, b, cfg) for a, b in combinations(members, 2))
        )
        if len(item.references) > cfg.max_evidence_references:
            raise IncompleteAnalysis("max_evidence_references")
        incidents.append(item)
        for uid in item.finding_ids:
            del remaining[uid]
    return Groups(tuple(incidents), tuple(remaining), comparisons)
