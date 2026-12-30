"""Score relationships and unique samples without stacking alert counts."""

from collections import defaultdict

from logsentinel.detection.models import SecurityFinding
from logsentinel.risk.config import RiskConfig
from logsentinel.risk.models import Contribution, Factors, Missing


def _part(cap: int, units: int, scale: int, explanation: str) -> Contribution:
    return Contribution(points=cap * units // scale, maximum=cap, explanation=explanation)


def _sequence(members: tuple[SecurityFinding, ...], cap: int) -> Contribution:
    # A direct recovery remains meaningful even if grouping is disabled.
    if any(f.rule_id == "LS-003" for f in members):
        return _part(cap, 5, 5, "Success after failures in one account, host and IP sequence.")
    if len(members) > 1:
        return _part(cap, 3, 5, "Burst linked to later success by correlation only.")
    return _part(cap, 0, 5, "No supported failure-to-success sequence.")


def _frequency(members: tuple[SecurityFinding, ...], cap: int, saturation: int) -> Contribution:
    samples: dict[str, set[int]] = defaultdict(set)
    for finding in members:
        refs = finding.record_references
        if finding.rule_id in ("LS-003", "LS-004"):
            refs = refs[:-1]  # Exclude the successful trigger from both samples.
        samples[finding.evidence_sha256].update(refs)
    distinct = max(len(records) for records in samples.values())
    return _part(
        cap,
        min(distinct, saturation),
        saturation,
        f"Peak of {distinct} distinct sampled failures or denials per file across "
        f"{len(samples)} digest(s). Saturates at {saturation}.",
    )


def _evaluate(
    members: tuple[SecurityFinding, ...],
    policy: RiskConfig,
    assets: frozenset[str],
    accounts: frozenset[str],
) -> tuple[Factors, tuple[Missing, ...]]:
    weights = policy.weights
    levels = ("low", "medium", "high", "critical")
    level = max(levels.index(f.severity) for f in members)
    hosts = {host for f in members for host in f.hosts}
    users = {user for f in members for user in f.usernames}
    asset = len(hosts) == 1 and hosts <= assets
    account = len(users) == 1 and users <= accounts
    off_hours = any(f.rule_id == "LS-004" for f in members)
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
        severity=_part(weights.severity, level + 1, 4, f"Highest severity is {levels[level]}."),
        correlation=_sequence(members, weights.correlation),
        frequency=_frequency(members, weights.frequency, policy.frequency_saturation),
        context=context,
    ), tuple(missing)
