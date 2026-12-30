"""Strict local correlation settings. Detection thresholds remain independent."""

import tomllib
from pathlib import Path
from typing import Literal, Self

from pydantic import Field, field_validator, model_validator

from logsentinel.correlation.models import Frozen, Strategy
from logsentinel.evidence import IngestionError, Limits, evidence


class CorrelationConfig(Frozen):
    enabled_strategies: tuple[Strategy, ...] = (
        "LC-001",
        "LC-002",
        "LC-003",
        "LC-004",
        "LC-005",
        "LC-006",
    )
    required_context: Literal["ip_user_host", "user_host"] = "ip_user_host"
    window_seconds: int = Field(default=300, ge=1, le=86400)
    max_duration_seconds: int = Field(default=600, ge=1, le=604800)
    max_files: int = Field(default=8, ge=1, le=32)
    max_total_bytes: int = Field(default=268435456, ge=1, le=1073741824)
    max_total_events: int = Field(default=200000, ge=1, le=1000000)
    max_total_findings: int = Field(default=60000, ge=1, le=200000)
    max_candidate_comparisons: int = Field(default=500000, ge=1, le=5000000)
    max_incidents: int = Field(default=30000, ge=1, le=100000)
    max_findings_per_incident: int = Field(default=3, ge=2, le=3)
    max_evidence_references: int = Field(default=30, ge=1, le=300)

    @field_validator("enabled_strategies", mode="before")
    @classmethod
    def from_array(cls, value: object) -> object:
        return tuple(value) if isinstance(value, list) else value

    @model_validator(mode="after")
    def validate_policy(self) -> Self:
        enabled = set(self.enabled_strategies)
        if len(enabled) != len(self.enabled_strategies):
            raise ValueError("duplicate strategy")
        required = {"LC-001", "LC-003", "LC-004", "LC-005"}
        if self.required_context == "ip_user_host":
            required.add("LC-002")
        if enabled and not required <= enabled:
            raise ValueError("missing required matching strategy")
        return self


def load_config(path: Path) -> CorrelationConfig:
    try:
        with evidence(path, Limits(file_bytes=65536)) as source:
            raw = b"".join(source.chunks)
        return CorrelationConfig.model_validate(tomllib.loads(raw.decode("utf-8")))
    except (IngestionError, ValueError, RecursionError, OverflowError):
        raise IngestionError("invalid_correlation_config") from None
