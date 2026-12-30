"""Strict offline limits for both the input population and the estimator."""

import tomllib
from pathlib import Path
from typing import Literal, Self

from pydantic import Field, model_validator

from logsentinel.correlation.models import Frozen
from logsentinel.evidence import IngestionError, Limits, evidence


class MLConfig(Frozen):
    window_minutes: int = Field(default=5, ge=1, le=60)
    seed: int = Field(default=42, ge=0, le=2**32 - 1)
    trees: int = Field(default=100, ge=10, le=256)
    sample_size: int = Field(default=256, ge=16, le=1024)
    percentile: int = Field(default=95, ge=50, le=99)
    threshold: float | None = Field(default=None, ge=0, le=1, allow_inf_nan=False)
    profile_min_windows: int = Field(default=3, ge=2, le=100)
    max_files: int = Field(default=12, ge=1, le=32)
    max_bytes: int = Field(default=268435456, ge=1, le=536870912)
    max_events: int = Field(default=200000, ge=1, le=400000)
    max_windows: int = Field(default=100000, ge=1, le=200000)
    max_profiles: int = Field(default=50000, ge=1, le=200000)
    max_anomalies: int = Field(default=50000, ge=1, le=100000)

    @model_validator(mode="after")
    def check_window(self) -> Self:
        if 60 % self.window_minutes:
            raise ValueError("window must divide one hour")
        return self


class BehaviorConfig(MLConfig):
    algorithm: Literal["behavior_svm"] = "behavior_svm"
    percentile: int = Field(default=99, ge=99, le=99)
    window_minutes: int = Field(default=5, ge=5, le=5)
    threshold: None = None
    trees: int = Field(default=100, ge=100, le=100)
    seed: int = Field(default=42, ge=42, le=42)
    sample_size: int = Field(default=256, ge=256, le=256)


def load_config(path: Path) -> MLConfig:
    try:
        with evidence(path, Limits(file_bytes=65536)) as source:
            raw = b"".join(source.chunks)
        data = tomllib.loads(raw.decode("utf-8"))
        policy = BehaviorConfig if "algorithm" in data else MLConfig
        return policy.model_validate(data)
    except (IngestionError, ValueError, RecursionError, OverflowError):
        raise IngestionError("invalid_ml_config") from None
