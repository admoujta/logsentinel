"""Frozen assessments. Derive totals and identities instead of accepting claims."""

import hashlib
from typing import Literal, Self

from pydantic import Field, computed_field, model_validator

from logsentinel.correlation.models import EvidenceReference, Frozen, incident_id_for
from logsentinel.detection.models import Digest, RuleId, Severity
from logsentinel.events import Label
from logsentinel.risk.config import Band, Points, Thresholds

Missing = Literal["asset_criticality", "account_sensitivity"]


class Contribution(Frozen):
    points: Points
    maximum: Points
    explanation: Label

    @model_validator(mode="after")
    def check_bound(self) -> Self:
        if self.points > self.maximum:
            raise ValueError("factor exceeds budget")
        return self


class Factors(Frozen):
    severity: Contribution
    correlation: Contribution
    frequency: Contribution
    context: Contribution

    @model_validator(mode="after")
    def check_budget(self) -> Self:
        if sum(f.maximum for _, f in self) != 100:
            raise ValueError("expected a 100-point budget")
        return self


class RiskAssessment(Frozen):
    engine_version: Literal["1.0"] = "1.0"
    policy_id: Digest
    subject_type: Literal["incident", "finding"]
    subject_id: Digest
    finding_ids: tuple[Digest, ...] = Field(min_length=1, max_length=3)
    rule_ids: tuple[RuleId, ...] = Field(min_length=1, max_length=3)
    severities: tuple[Severity, ...] = Field(min_length=1, max_length=3)
    factors: Factors
    thresholds: Thresholds
    references: tuple[EvidenceReference, ...] = Field(min_length=1, max_length=300)
    missing_context: tuple[Missing, ...]
    limitations: tuple[Label, ...] = Field(min_length=1)
    recommendations: tuple[Label, ...] = Field(min_length=1)

    @model_validator(mode="after")
    def check_subject(self) -> Self:
        ids = self.finding_ids
        if (
            len(ids) != len(set(ids))
            or len(ids) != len(self.rule_ids)
            or len(ids) != len(self.severities)
            or len(set(self.references)) != len(self.references)
            or len(set(self.missing_context)) != len(self.missing_context)
            or (self.subject_type == "finding" and ids != (self.subject_id,))
            or (
                self.subject_type == "incident"
                and (len(ids) < 2 or self.subject_id != incident_id_for(ids))
            )
        ):
            raise ValueError("inconsistent assessment provenance")
        return self

    @computed_field
    @property
    def assessment_id(self) -> str:
        key = f"risk/{self.engine_version}/{self.policy_id}/{self.subject_type}/{self.subject_id}"
        return hashlib.sha256(key.encode("ascii")).hexdigest()

    @computed_field
    @property
    def evidence_digests(self) -> tuple[str, ...]:
        return tuple(sorted({r.sha256 for r in self.references}))

    @computed_field
    @property
    def score(self) -> int:
        return sum(f.points for _, f in self.factors)

    @computed_field
    @property
    def classification(self) -> Band:
        return self.thresholds.classify(self.score)
