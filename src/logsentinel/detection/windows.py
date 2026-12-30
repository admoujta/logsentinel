"""Per-analysis, event-time windows with a shared active group budget."""

from collections import deque
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from itertools import islice

from logsentinel.detection.config import WindowRule
from logsentinel.detection.models import RuleId
from logsentinel.events import SecurityEvent


class IncompleteAnalysis(Exception):
    """Only fixed reason codes should cross the presentation boundary."""

    def __init__(self, code: str, accepted: int | None = None, rejected: int | None = None):
        super().__init__(code)
        self.accepted = accepted
        self.rejected = rejected


@dataclass(frozen=True, slots=True)
class Observation:
    ordinal: int
    timestamp: datetime
    action: str
    outcome: str
    source_ip: str | None
    user: str | None
    host: str | None

    @classmethod
    def capture(cls, ordinal: int, event: SecurityEvent) -> "Observation":
        """Keep only rule inputs. Embedded source claims never enter detection."""
        return cls(
            ordinal,
            event.timestamp,
            event.action,
            event.outcome,
            str(event.source_ip) if event.source_ip else None,
            event.user,
            event.host,
        )


Key = tuple[str | None, ...]
Group = tuple[RuleId, Key]


@dataclass(slots=True)
class Bucket:
    records: deque[Observation] = field(default_factory=deque)
    # Ordered by last occurrence. Expiry only removes a user's last remaining entry.
    latest: dict[str, Observation] = field(default_factory=dict)

    def sample(self, trigger: Observation, cap: int) -> tuple[Observation, ...]:
        candidates = self.latest.values() if self.latest else self.records
        prefix = islice(candidates, min(cap - 1, len(candidates)))
        return (*(item for item in prefix if item is not trigger), trigger)


class Windows:
    def __init__(self, max_groups: int):
        self.max_groups = max_groups
        self.groups: dict[Group, Bucket] = {}
        self.queues: dict[RuleId, deque[tuple[Group, Observation]]] = {}
        self.spans: dict[RuleId, timedelta] = {}

    def advance(self, now: datetime) -> None:
        for rule, queue in self.queues.items():
            while queue and now - queue[0][1].timestamp > self.spans[rule]:
                key, old = queue.popleft()
                group = self.groups.get(key)
                # A successful login may already have consumed this sequence.
                if group is None or group.records[0] is not old:
                    continue
                group.records.popleft()
                user = old.user
                if user and group.latest.get(user) is old:
                    del group.latest[user]
                if not group.records:
                    del self.groups[key]

    def record(
        self, rule: RuleId, settings: WindowRule, key: Key, item: Observation
    ) -> tuple[Bucket, bool]:
        """Return the updated bucket and whether this event crossed the threshold."""
        index = (rule, key)
        if index not in self.groups:
            if len(self.groups) >= self.max_groups:
                raise IncompleteAnalysis("max_groups")
            self.groups[index] = Bucket()
        group = self.groups[index]
        if rule not in self.queues:
            self.queues[rule] = deque()
            self.spans[rule] = timedelta(seconds=settings.window_seconds)
        self.queues[rule].append((index, item))
        group.records.append(item)
        if rule == "LS-002":
            user = item.user
            if user is None:
                raise ValueError("spray requires an account")
            before = len(group.latest)
            group.latest.pop(user, None)
            group.latest[user] = item
            crossed = before < settings.threshold <= len(group.latest)
        else:
            crossed = len(group.records) == settings.threshold
        return group, crossed

    def consume(self, key: Key) -> Bucket | None:
        return self.groups.pop(("LS-003", key), None)
