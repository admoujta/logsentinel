"""Validated analyst input, lifecycle states and case identity."""

import unicodedata
from typing import Annotated, Literal

from pydantic import Field, TypeAdapter, field_validator

from logsentinel.correlation.models import Frozen
from logsentinel.risk.config import Band

Status = Literal["OPEN", "IN_PROGRESS", "RESOLVED", "CLOSED"]
Identity = Annotated[str, Field(pattern=r"^[a-f0-9]{32}$")]
ACTOR = TypeAdapter(Annotated[str, Field(pattern=r"^[A-Za-z0-9_.-]{1,64}$")])
IDENTITY = TypeAdapter(Identity)
TRANSITIONS = {
    "OPEN": {"IN_PROGRESS"},
    "IN_PROGRESS": {"RESOLVED"},
    "RESOLVED": {"IN_PROGRESS", "CLOSED"},
    "CLOSED": {"IN_PROGRESS"},
}


class Details(Frozen):
    title: str = Field(min_length=1, max_length=160)
    description: str = Field(default="", max_length=2048)
    analyst: str | None = Field(default=None, min_length=1, max_length=64)
    priority: Band = "MEDIUM"

    @field_validator("title", "description", "analyst")
    @classmethod
    def safe(cls, value: str | None) -> str | None:
        if value and (not value.strip() or any(unicodedata.category(c)[0] == "C" for c in value)):
            raise ValueError("invalid metadata")
        return value


class Investigation(Details):
    case_id: Identity
    status: Status
    created: str
    modified: str
    closed: str | None
    closed_by: str | None


class Attempt(Frozen):
    case_id: Identity
    run_id: Identity
    kind: Literal["rules", "ml"]
    config_id: str
    started: str
