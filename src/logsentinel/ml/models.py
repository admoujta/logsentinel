"""Public, immutable ML results contain no executable estimator objects."""

import hashlib
from typing import Annotated, Literal, Self

from pydantic import AwareDatetime, Field, FiniteFloat, computed_field, model_validator

from logsentinel.correlation.models import Frozen
from logsentinel.detection.models import Digest, Ordinal
from logsentinel.ml.config import BehaviorConfig, MLConfig
from logsentinel.ml.features import BEHAVIOR, NAMES, SCHEMA

Score = Annotated[FiniteFloat, Field(ge=0, le=1)]
Nonnegative = Annotated[FiniteFloat, Field(ge=0)]
Scope = Literal["source", "host", "account", "unknown"]


class Source(Frozen):
    sha256: Digest
    format: str
    records: Ordinal
    duplicates: int = Field(ge=0)


class ModelCard(Frozen):
    algorithm: Literal["IsolationForest/1.0"] = "IsolationForest/1.0"
    schema_id: str = SCHEMA
    features: tuple[str, ...] = NAMES
    config: MLConfig
    python: str
    numpy: str
    sklearn: str
    scipy: str
    training: tuple[Source, ...] = Field(min_length=1)
    calibration: tuple[Source, ...]
    last_fit_bucket: AwareDatetime
    first_calibration_bucket: AwareDatetime
    last_calibration_bucket: AwareDatetime
    fit_windows: int = Field(ge=32)
    calibration_windows: int = Field(ge=8)
    profiles: int = Field(ge=0)
    effective_samples: Ordinal
    threshold: Score
    statistical_threshold: Nonnegative
    limitations: tuple[str, ...] = (
        "Historical data can contain attacks or omit normal business activity.",
        "Calibration assumes representative traffic. Drift can change alert rates.",
    )

    @computed_field
    @property
    def model_id(self) -> str:
        raw = self.model_dump_json(exclude_computed_fields=True)
        return hashlib.sha256(raw.encode()).hexdigest()


class Deviation(Frozen):
    feature: str
    observed: Nonnegative
    training_median: Nonnegative
    scaled_delta: FiniteFloat


class ScoredWindow(Frozen):
    model_id: Digest
    population_id: Digest
    schema_id: str = SCHEMA
    subject_scope: Scope
    start: AwareDatetime
    minutes: int = Field(ge=1, le=60)
    sha256: Digest
    ordinals: tuple[Ordinal, ...] = Field(min_length=1)
    values: tuple[Nonnegative, ...] = Field(min_length=len(NAMES), max_length=len(NAMES))
    missing_context: tuple[Literal["source_ip", "host", "user"], ...]
    established_profiles: tuple[Scope, ...]
    score: Score
    threshold: Score
    statistical_score: Nonnegative
    deviations: tuple[Deviation, ...] = Field(max_length=3)
    finding_ids: tuple[Digest, ...]
    limitations: tuple[str, ...] = (
        "Unusual activity can be legitimate. Deviations are descriptive, not forest attribution.",
        "Shared infrastructure and missing fields can mix subjects. Verify the original records.",
    )
    recommendations: tuple[str, ...] = (
        "Confirm ownership, maintenance, outages and changes in collection before escalation.",
    )

    @model_validator(mode="after")
    def check_members(self) -> Self:
        if len(set(self.ordinals)) != len(self.ordinals) or len(set(self.finding_ids)) != len(
            self.finding_ids
        ):
            raise ValueError("duplicate window member")
        return self

    @computed_field
    @property
    def anomaly_id(self) -> str | None:
        if self.score <= self.threshold:
            return None
        key = f"anomaly/1/{self.model_id}/{self.population_id}/{self.sha256}/{self.ordinals[0]}"
        return hashlib.sha256(key.encode()).hexdigest()

    @computed_field
    @property
    def signal(self) -> str:
        if self.score > self.threshold:
            return "corroborated" if self.finding_ids else "ml_only"
        return "rule_only" if self.finding_ids else "neither"


class BehaviorCard(ModelCard):
    algorithm: Literal["OneClassSVM/1.0"] = "OneClassSVM/1.0"
    schema_id: str = "failure-behavior/1.0"
    features: tuple[str, ...] = BEHAVIOR
    config: BehaviorConfig
    threshold: FiniteFloat
    kernel: Literal["rbf"] = "rbf"
    gamma: Literal["scale"] = "scale"
    nu: float = 0.05
    cache_mib: int = 32
    max_iterations: int = 10000
    support_vectors: Ordinal


class BehaviorWindow(ScoredWindow):
    schema_id: str = "failure-behavior/1.0"
    score: FiniteFloat
    threshold: FiniteFloat
    values: tuple[Nonnegative, ...] = Field(min_length=len(BEHAVIOR), max_length=len(BEHAVIOR))
    limitations: tuple[str, ...] = (
        "Deviations describe failure interactions. They cannot establish cause.",
        "Activity without authentication failures maps to the same vector. Review rules.",
    )
