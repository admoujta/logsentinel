"""Score relationships and unique samples without stacking alert counts."""

from collections import defaultdict
from typing import NamedTuple

from logsentinel.detection.models import SecurityFinding
from logsentinel.risk.config import RiskConfig
from logsentinel.risk.models import Contribution, Factors, Missing

LEVELS = ("low", "medium", "high", "critical")


class _Signals(NamedTuple):
    level: int
    recovery: bool
    linked: bool
    distinct: int
    sources: int
    asset: bool
    account: bool
    off_hours: bool


def _part(cap: int, units: int, scale: int, explanation: str) -> Contribution:
    return Contribution(points=cap * units // scale, maximum=cap, explanation=explanation)


def _sequence(signals: _Signals, cap: int) -> Contribution:
    # A direct recovery remains meaningful even if grouping is disabled.
    if signals.recovery:
        return _part(cap, 5, 5, "Success after failures in one account, host and IP sequence.")
    if signals.linked:
        return _part(cap, 3, 5, "Burst linked to later success by correlation only.")
    return _part(cap, 0, 5, "No supported failure-to-success sequence.")


def _signals(
    members: tuple[SecurityFinding, ...],
    assets: frozenset[str],
    accounts: frozenset[str],
) -> _Signals:
    samples: dict[str, set[int]] = defaultdict(set)
    for finding in members:
        refs = finding.record_references
        if finding.rule_id in ("LS-003", "LS-004"):
            refs = refs[:-1]  # Exclude the successful trigger from both samples.
        samples[finding.evidence_sha256].update(refs)
    hosts = {host for f in members for host in f.hosts}
    users = {user for f in members for user in f.usernames}
    return _Signals(
        level=max(LEVELS.index(f.severity) for f in members),
        recovery=any(f.rule_id == "LS-003" for f in members),
        linked=len(members) > 1,
        distinct=max(len(records) for records in samples.values()),
        sources=len(samples),
        asset=len(hosts) == 1 and hosts <= assets,
        account=len(users) == 1 and users <= accounts,
        off_hours=any(f.rule_id == "LS-004" for f in members),
    )


def _evaluate(policy: RiskConfig, signals: _Signals) -> tuple[Factors, tuple[Missing, ...]]:
    weights = policy.weights
    saturation = policy.frequency_saturation
    frequency = _part(
        weights.frequency,
        min(signals.distinct, saturation),
        saturation,
        f"Maximum distinct sampled failures or denials in one file is {signals.distinct}. "
        f"Files represented {signals.sources}. Saturates at {saturation}.",
    )
    asset, account, off_hours = signals.asset, signals.account, signals.off_hours
    level = signals.level
    missing: list[Missing] = []
    if not asset:
        missing.append("asset_criticality")
    if not account:
        missing.append("account_sensitivity")
    context = _part(
        weights.context,
        2 * asset + 2 * account + off_hours,
        5,
        f"Critical asset {'matched' if asset else 'unknown'}, "
        f"sensitive account {'matched' if account else 'unknown'}, "
        f"off-hours success {'observed' if off_hours else 'not observed'}.",
    )
    return Factors(
        severity=_part(weights.severity, level + 1, 4, f"Highest severity is {LEVELS[level]}."),
        correlation=_sequence(signals, weights.correlation),
        frequency=frequency,
        context=context,
    ), tuple(missing)
