"""Strict rule configuration read through the verified local file boundary."""

import tomllib
from datetime import UTC, time, tzinfo
from functools import cached_property
from pathlib import Path
from typing import Self
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator, model_validator

from logsentinel.detection.models import Severity
from logsentinel.evidence import IngestionError, Limits, evidence


class Settings(BaseModel):
    model_config = ConfigDict(frozen=True, strict=True, extra="forbid", hide_input_in_errors=True)


class Rule(Settings):
    enabled: bool = True
    severity: Severity = "medium"


class WindowRule(Rule):
    threshold: int = Field(default=5, ge=2, le=100_000)
    window_seconds: int = Field(default=60, ge=1, le=604800)


class Hours(Rule):
    severity: Severity = "low"
    timezone: str = Field(default="UTC", min_length=1, max_length=100)
    start: str = "08:00"
    end: str = "18:00"
    weekends_working: bool = False

    @cached_property
    def zone(self) -> tzinfo:
        """Resolve once during validation. UTC requires no system timezone files."""
        if self.timezone == "UTC":
            return UTC
        if self.timezone in {"localtime", "posixrules"} or self.timezone.startswith(
            ("posix/", "right/")
        ):
            raise ValueError("use an explicit timezone")
        try:
            return ZoneInfo(self.timezone)
        except (ZoneInfoNotFoundError, ValueError, OSError):
            raise ValueError("unknown timezone") from None

    @field_validator("start", "end")
    @classmethod
    def clock(cls, value: str) -> str:
        if len(value) != 5 or time.fromisoformat(value).isoformat(timespec="minutes") != value:
            raise ValueError("expected HH:MM")
        return value

    @model_validator(mode="after")
    def validate_schedule(self) -> Self:
        _ = self.zone
        if self.start == self.end:
            raise ValueError("empty schedule")
        return self


class DetectionConfig(Settings):
    max_groups: int = Field(default=20_000, ge=1, le=200_000)
    max_events: int = Field(default=150_000, ge=1, le=1_000_000)
    max_findings: int = Field(default=50_000, ge=1, le=100_000)
    max_references: int = Field(default=10, ge=1, le=100)
    failures: WindowRule = Field(default=WindowRule(), alias="LS-001")
    spray: WindowRule = Field(
        default=WindowRule(window_seconds=300, severity="high"), alias="LS-002"
    )
    recovery: WindowRule = Field(
        default=WindowRule(threshold=3, window_seconds=300, severity="high"), alias="LS-003"
    )
    hours: Hours = Field(default=Hours(), alias="LS-004")
    ssh: WindowRule = Field(default=WindowRule(), alias="LS-005")
    firewall: WindowRule = Field(default=WindowRule(threshold=20), alias="LS-006")

    @model_validator(mode="before")
    @classmethod
    def preserve_defaults(cls, data: object) -> object:
        # A partial table must preserve the defaults specific to that rule.
        if not isinstance(data, dict):
            return data
        merged = data.copy()
        for field in cls.model_fields.values():
            value = data.get(field.alias)
            if field.alias and isinstance(value, dict):
                merged[field.alias] = field.default.model_dump() | value
        return merged

    @property
    def enabled(self) -> tuple[str, ...]:
        return tuple(
            field.alias
            for name, field in type(self).model_fields.items()
            if field.alias and getattr(self, name).enabled
        )


def load_config(path: Path) -> DetectionConfig:
    try:
        with evidence(path, Limits(file_bytes=65536)) as source:
            raw = b"".join(source.chunks)
        return DetectionConfig.model_validate(tomllib.loads(raw.decode("utf-8")))
    except (IngestionError, ValidationError, ValueError, RecursionError, OverflowError):
        raise IngestionError("invalid_config") from None
