"""UTC source windows. Only closed training buckets update behavioral history."""

import math
from collections import Counter, defaultdict
from collections.abc import Iterator
from dataclasses import dataclass
from datetime import datetime
from itertools import groupby

from logsentinel.detection.rules import AUTH
from logsentinel.detection.windows import IncompleteAnalysis, Observation
from logsentinel.ml.config import MLConfig

SCHEMA = "source-window/1.0"
NAMES = (
    "failures",
    "successes",
    "failures_per_success_plus_one",
    "distinct_accounts",
    "max_sources_per_account",
    "auth_per_minute",
    "mean_gap_seconds",
    "off_hours_auth",
    "denials_per_minute",
    "source_volume_shift",
    "host_volume_shift",
    "account_volume_shift",
    "account_idle_days",
)
BEHAVIOR = (
    "failures",
    "failures_per_success_plus_one",
    "failures_times_gap",
    "failures_times_accounts",
    "failures_times_additional_sources",
)


def behavior(values: tuple[float, ...]) -> tuple[float, ...]:
    failures, _, ratio, accounts, peers, _, gap = values[:7]
    return failures, ratio, failures * gap, failures * accounts, failures * max(peers - 1, 0)


type Key = tuple[str, ...]
type Row = tuple[str, Observation]


@dataclass(frozen=True, slots=True)
class Window:
    digest: str
    start: datetime
    scope: str
    ordinals: tuple[int, ...]
    values: tuple[float, ...]
    missing: tuple[str, ...]
    established: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class History:
    windows: int
    total: int
    last: datetime


type Profiles = dict[Key, History]


def bucket(time: datetime, minutes: int) -> datetime:
    return time.replace(minute=time.minute // minutes * minutes, second=0, microsecond=0)


def _keys(o: Observation) -> Iterator[Key]:
    if o.source_ip:
        yield ("source", o.source_ip)
    if o.host:
        yield ("host", o.host)
        if o.user:
            yield ("account", o.host, o.user)


def _subject(o: Observation) -> Key:
    if o.source_ip:
        return ("source", o.source_ip)
    if o.host and o.user:
        return ("account", o.host, o.user)
    if o.host:
        return ("host", o.host)
    return ("unknown",)


def _window(
    digest: str,
    start: datetime,
    scope: str,
    events: list[Observation],
    sources: dict[Key, set[str]],
    counts: Counter[Key],
    profiles: Profiles,
    cfg: MLConfig,
) -> Window:
    auth = [o for o in events if o.action in AUTH]
    failures = sum(o.outcome == "failure" for o in auth)
    successes = sum(o.outcome == "success" for o in auth)
    off = sum(o.timestamp.weekday() >= 5 or not 8 <= o.timestamp.hour < 18 for o in auth)
    accounts = {(o.host, o.user) for o in auth if o.host and o.user}
    fanout = max((len(sources[("account", h, u)]) for h, u in accounts), default=0)
    gap = (
        (auth[-1].timestamp - auth[0].timestamp).total_seconds() / (len(auth) - 1)
        if len(auth) > 1
        else 0
    )
    denials = sum(o.action == "firewall_deny" for o in events)
    established = set()
    missing = tuple(
        field
        for field in ("host", "user", "source_ip")
        if any(getattr(o, field) is None for o in events)
    )
    shifts: dict[str, float] = defaultdict(float)
    idle = 0.0
    for key in {k for o in events for k in _keys(o)}:
        prior = profiles.get(key)
        if prior is None or prior.windows < cfg.profile_min_windows:
            continue
        kind = key[0]
        established.add(kind)
        shift = abs(math.log((1 + counts[key]) / (1 + prior.total / prior.windows)))
        shifts[kind] = max(shifts[kind], shift)
        if kind == "account":
            idle = max(idle, (start - prior.last).total_seconds() / 86400)
    return Window(
        digest,
        start,
        scope,
        tuple(o.ordinal for o in events),
        (
            failures,
            successes,
            failures / (successes + 1),
            len(accounts),
            fanout,
            len(auth) / cfg.window_minutes,
            gap,
            off,
            denials / cfg.window_minutes,
            shifts["source"],
            shifts["host"],
            shifts["account"],
            idle,
        ),
        missing,
        tuple(sorted(established)),
    )


def extract(rows: list[Row], cfg: MLConfig, profiles: Profiles, *, fit: bool) -> list[Window]:
    """Rows are per-file deduplicated. Extract complete windows in chronological order."""
    rows.sort(key=lambda r: (r[1].timestamp, r[0], r[1].ordinal))
    result = []
    for start, batch in groupby(rows, lambda r: bucket(r[1].timestamp, cfg.window_minutes)):
        groups: dict[tuple[str, Key], list[Observation]] = defaultdict(list)
        counts: Counter[Key] = Counter()
        sources: dict[Key, set[str]] = defaultdict(set)
        for digest, o in batch:
            if o.action not in AUTH and o.action != "firewall_deny":
                continue
            groups[digest, _subject(o)].append(o)
            if len(result) + len(groups) > cfg.max_windows:
                raise IncompleteAnalysis("max_windows")
            counts.update(_keys(o))
            if len(counts) > cfg.max_profiles:
                raise IncompleteAnalysis("max_profiles")
            if o.action in AUTH and o.host and o.user and o.source_ip:
                sources["account", o.host, o.user].add(o.source_ip)
        for (digest, subject), events in groups.items():
            result.append(
                _window(digest, start, subject[0], events, sources, counts, profiles, cfg)
            )
        if fit:
            for key, n in counts.items():
                old = profiles.get(key, History(0, 0, start))
                profiles[key] = History(old.windows + 1, old.total + n, start)
                if len(profiles) > cfg.max_profiles:
                    raise IncompleteAnalysis("max_profiles")
    return result
