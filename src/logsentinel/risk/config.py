"""Bounded, immutable scoring settings and canonical policy identity."""

import hashlib
import json
import tomllib
from pathlib import Path
from typing import Annotated, Literal, Self

from pydantic import Field, field_validator, model_validator

from logsentinel.correlation.config import CorrelationConfig
from logsentinel.correlation.models import Frozen
from logsentinel.events import Label
from logsentinel.evidence import IngestionError, Limits, evidence

Points = Annotated[int, Field(ge=0, le=100)]
Band = Literal["LOW", "MEDIUM", "HIGH", "CRITICAL"]


class Weights(Frozen):
    severity: Points = 40
    correlation: Points = 25
    frequency: Points = 20
    context: Points = 15

    @model_validator(mode="after")
    def check_sum(self) -> Self:
        if self.severity + self.correlation + self.frequency + self.context != 100:
            raise ValueError("weights must total 100")
        return self


class Thresholds(Frozen):
    medium: Points = 30
    high: Points = 60
    critical: Points = 80

    @model_validator(mode="after")
    def check_order(self) -> Self:
        if not 0 < self.medium < self.high < self.critical:
            raise ValueError("each band needs at least one score")
        return self

    def classify(self, score: int) -> Band:
        if score >= self.critical:
            return "CRITICAL"
        if score >= self.high:
            return "HIGH"
        return "MEDIUM" if score >= self.medium else "LOW"


class RiskConfig(Frozen):
    weights: Weights = Weights()
    thresholds: Thresholds = Thresholds()
    frequency_saturation: int = Field(default=8, ge=1, le=10)
    critical_assets: tuple[Label, ...] = Field(default=(), max_length=1024)
    sensitive_accounts: tuple[Label, ...] = Field(default=(), max_length=1024)
    max_assessments: int = Field(default=60000, ge=1, le=200000)
    correlation: CorrelationConfig = CorrelationConfig()

    @field_validator("critical_assets", "sensitive_accounts", mode="before")
    @classmethod
    def from_array(cls, value: object) -> object:
        return tuple(value) if isinstance(value, list) else value

    @field_validator("critical_assets", "sensitive_accounts")
    @classmethod
    def canonical_labels(cls, values: tuple[str, ...]) -> tuple[str, ...]:
        if len(values) != len(set(values)):
            raise ValueError("duplicate context label")
        return tuple(sorted(values))

    @property
    def policy_id(self) -> str:
        data = self.model_dump(mode="json")
        data["correlation"]["enabled_strategies"].sort()
        key = json.dumps(data, sort_keys=True, separators=(",", ":"))
        return hashlib.sha256(key.encode("ascii")).hexdigest()


def load_config(path: Path) -> RiskConfig:
    try:
        with evidence(path, Limits(file_bytes=65536)) as source:
            raw = b"".join(source.chunks)
        return RiskConfig.model_validate(tomllib.loads(raw.decode("utf-8")))
    except (IngestionError, ValueError, RecursionError, OverflowError):
        raise IngestionError("invalid_risk_config") from None
