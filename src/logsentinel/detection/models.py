"""Immutable, self-describing investigation leads."""

import hashlib
from typing import Annotated, Literal, Self

from pydantic import (
    AwareDatetime,
    BaseModel,
    ConfigDict,
    Field,
    IPvAnyAddress,
    computed_field,
    model_validator,
)

from logsentinel.events import Label

Severity = Literal["low", "medium", "high", "critical"]
RuleId = Literal["LS-001", "LS-002", "LS-003", "LS-004", "LS-005", "LS-006"]
Digest = Annotated[str, Field(pattern=r"^[a-f0-9]{64}$")]
Ordinal = Annotated[int, Field(gt=0, strict=True)]


class SecurityFinding(BaseModel):
    """A hypothesis for review. All references are physical input ordinals."""

    model_config = ConfigDict(frozen=True, extra="forbid", hide_input_in_errors=True)

    rule_id: RuleId
    rule_version: Literal["1.0"] = "1.0"
    title: Label
    description: Label
    severity: Severity
    first_observed: AwareDatetime
    last_observed: AwareDatetime
    source_ips: tuple[IPvAnyAddress, ...]
    usernames: tuple[Label, ...]
    hosts: tuple[Label, ...]
    evidence_sha256: Digest
    record_references: tuple[Ordinal, ...] = Field(min_length=1, max_length=100)
    observed_count: Ordinal
    threshold: Ordinal
    window_seconds: Ordinal | None
    explanation: Label
    mitre: tuple[Literal["T1110", "T1110.003", "T1078"], ...]
    recommendations: tuple[Label, ...] = Field(min_length=1)
    limitations: tuple[Label, ...] = Field(min_length=1)

    @model_validator(mode="after")
    def validate_evidence(self) -> Self:
        if self.first_observed > self.last_observed or self.observed_count < self.threshold:
            raise ValueError("inconsistent observation range or count")
        refs = self.record_references
        if len(set(refs)) != len(refs) or len(refs) > self.observed_count:
            raise ValueError("inconsistent physical references")
        return self

    @computed_field
    @property
    def finding_id(self) -> str:
        """One trigger per rule version, original file and physical record."""
        identity = (
            f"{self.rule_id}/{self.rule_version}/{self.evidence_sha256}/"
            f"{self.record_references[-1]}"
        )
        return hashlib.sha256(identity.encode("ascii")).hexdigest()
