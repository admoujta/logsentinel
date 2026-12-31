"""Operator choices and explicit resource budgets."""

from typing import Literal, Self

from pydantic import model_validator

from logsentinel.correlation.models import Frozen
from logsentinel.investigations.models import Identity

PDF_LIMIT = 4 * 1024 * 1024
MANIFEST_LIMIT = 32 * 1024
PAGE_LIMIT = 96
DETAIL_LIMIT = 120
SUMMARY_LIMIT = 10
SOURCE_LIMIT = 32


class ReportError(Exception):
    """Only fixed diagnostics cross the user interface."""


class Request(Frozen):
    case_id: Identity
    run_id: Identity
    type: Literal["executive", "technical", "forensic"]
    profile: Literal["redacted", "detailed"] = "redacted"
    authorize_detailed: bool = False
    verify_evidence: bool = False
    summary: bool = False

    @model_validator(mode="after")
    def permission(self) -> Self:
        if self.profile == "detailed" and not self.authorize_detailed:
            raise ValueError("detailed disclosure requires confirmation")
        return self

    @property
    def limit(self) -> int:
        return SUMMARY_LIMIT if self.summary else DETAIL_LIMIT
