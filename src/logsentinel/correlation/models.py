"""Immutable incident hypotheses derived from a chronological clique of findings."""

import hashlib
from datetime import datetime
from itertools import combinations
from typing import Literal, Self

from pydantic import BaseModel, ConfigDict, Field, computed_field, model_validator

from logsentinel.detection.models import Digest, Ordinal, RuleId, SecurityFinding
from logsentinel.events import Label

Strategy = Literal["LC-001", "LC-002", "LC-003", "LC-004", "LC-005", "LC-006"]


def incident_id_for(finding_ids: tuple[str, ...], version: str = "1.0") -> str:
    """Bind the incident identity to the complete, order-independent membership."""
    key = "/".join(("incident", version, *sorted(finding_ids)))
    return hashlib.sha256(key.encode("ascii")).hexdigest()


def order(finding: SecurityFinding) -> tuple[datetime, str, int, str]:
    return (
        finding.last_observed,
        finding.evidence_sha256,
        finding.record_references[-1],
        finding.rule_id,
    )


class Frozen(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid", strict=True, hide_input_in_errors=True)


class EvidenceReference(Frozen):
    sha256: Digest
    ordinal: Ordinal


class Link(Frozen):
    left: Digest
    right: Digest
    strategies: tuple[Strategy, ...] = Field(min_length=1)
    reason: Label


class SecurityIncident(Frozen):
    """Derive all membership and provenance fields from the same immutable timeline."""

    engine_version: Literal["1.0"] = "1.0"
    title: Literal["Authentication sequence"] = "Authentication sequence"
    description: Literal["Related authentication leads for analyst review."] = (
        "Related authentication leads for analyst review."
    )
    timeline: tuple[SecurityFinding, ...] = Field(min_length=2, max_length=3)
    links: tuple[Link, ...] = Field(min_length=1, max_length=3)

    @model_validator(mode="after")
    def check_membership(self) -> Self:
        if tuple(sorted(self.timeline, key=order)) != self.timeline:
            raise ValueError("unordered timeline")
        ids = self.finding_ids
        pairs = {(edge.left, edge.right) for edge in self.links}
        if (
            len(set(ids)) != len(ids)
            or len(pairs) != len(self.links)
            or pairs != set(combinations(ids, 2))
        ):
            raise ValueError("expected one directed explanation per distinct pair")
        return self

    @computed_field
    @property
    def finding_ids(self) -> tuple[str, ...]:
        return tuple(f.finding_id for f in self.timeline)

    @computed_field
    @property
    def incident_id(self) -> str:
        return incident_id_for(self.finding_ids, self.engine_version)

    @computed_field
    @property
    def first_observed(self) -> datetime:
        return min(f.first_observed for f in self.timeline)

    @computed_field
    @property
    def last_observed(self) -> datetime:
        return self.timeline[-1].last_observed

    @computed_field
    @property
    def rule_ids(self) -> tuple[RuleId, ...]:
        return tuple(dict.fromkeys(f.rule_id for f in self.timeline))

    @computed_field
    @property
    def evidence_digests(self) -> tuple[str, ...]:
        return tuple(sorted({f.evidence_sha256 for f in self.timeline}))

    @computed_field
    @property
    def references(self) -> tuple[EvidenceReference, ...]:
        pairs = {(f.evidence_sha256, n) for f in self.timeline for n in f.record_references}
        return tuple(EvidenceReference(sha256=d, ordinal=n) for d, n in sorted(pairs))

    @computed_field
    @property
    def source_ips(self) -> tuple[str, ...]:
        return tuple(sorted({str(ip) for f in self.timeline for ip in f.source_ips}))

    @computed_field
    @property
    def usernames(self) -> tuple[str, ...]:
        return tuple(sorted({u for f in self.timeline for u in f.usernames}))

    @computed_field
    @property
    def hosts(self) -> tuple[str, ...]:
        return tuple(sorted({h for f in self.timeline for h in f.hosts}))

    @computed_field
    @property
    def mitre(self) -> tuple[str, ...]:
        return tuple(sorted({t for f in self.timeline for t in f.mitre}))

    @computed_field
    @property
    def recommendations(self) -> tuple[str, ...]:
        return tuple(dict.fromkeys(r for f in self.timeline for r in f.recommendations))

    @computed_field
    @property
    def limitations(self) -> tuple[str, ...]:
        return (
            "Shared labels and timing cannot establish identity or compromise.",
            "Findings and files can describe the same activity. References may be sampled.",
            *dict.fromkeys(r for f in self.timeline for r in f.limitations),
        )
