"""Versioned contract for normalized events from local sources."""

from datetime import UTC, datetime
from typing import Annotated, Literal

from pydantic import (
    AwareDatetime,
    BaseModel,
    ConfigDict,
    Field,
    IPvAnyAddress,
    StringConstraints,
    field_validator,
)

Label = Annotated[
    str,
    StringConstraints(
        strict=True,
        min_length=1,
        max_length=256,
        pattern=r"^[^\x00-\x1f\x7f-\x9f]*[^\s\x00-\x1f\x7f-\x9f][^\x00-\x1f\x7f-\x9f]*$",
    ),
]


class SecurityEvent(BaseModel):
    """A source observation without an inferred threat classification."""

    model_config = ConfigDict(extra="forbid", frozen=True, hide_input_in_errors=True)

    schema_version: Literal["1"] = "1"
    source_id: Label
    record_number: Annotated[int, Field(strict=True, gt=0)]
    timestamp: AwareDatetime
    action: Label
    outcome: Literal["success", "failure", "unknown"] = "unknown"
    host: Label | None = None
    user: Label | None = None
    source_ip: IPvAnyAddress | None = None

    @field_validator("timestamp", mode="before")
    @classmethod
    def parse_timestamp(cls, value: object) -> datetime:
        if isinstance(value, datetime):
            return value
        if isinstance(value, str):
            return datetime.fromisoformat(value)
        raise ValueError("Expected a datetime or ISO 8601 string")

    @field_validator("timestamp")
    @classmethod
    def normalize_time(cls, value: datetime) -> datetime:
        return value.astimezone(UTC)

    @field_validator("source_ip", mode="before")
    @classmethod
    def require_ip_text(cls, value: object) -> object:
        if value is not None and not isinstance(value, str):
            raise ValueError("Expected an IP address string")
        return value
