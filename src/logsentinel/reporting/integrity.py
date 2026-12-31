"""Canonical detached reference. This does not authenticate either artifact."""

import hashlib
import json
from dataclasses import dataclass
from datetime import datetime
from importlib.metadata import version
from pathlib import Path
from typing import Literal, Self

from pydantic import Field, PositiveInt, model_validator

from logsentinel.correlation.models import Frozen
from logsentinel.detection.models import Digest
from logsentinel.evidence import Limits, evidence, verify_binding
from logsentinel.investigations.models import Identity
from logsentinel.reporting.models import (
    DETAIL_LIMIT,
    MANIFEST_LIMIT,
    PAGE_LIMIT,
    PDF_LIMIT,
    SOURCE_LIMIT,
    SUMMARY_LIMIT,
    ReportError,
)
from logsentinel.reporting.snapshots import Snapshot

PDF = "report.pdf"
REFERENCE = "report.manifest.json"
type Section = Literal["findings", "incidents", "assessments", "anomalies", "history", "audit"]
type Check = Literal["stored only", "matched at read", "unavailable or changed", "digest mismatch"]


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def canonical(obj: dict) -> bytes:
    return json.dumps(obj, separators=(",", ":"), sort_keys=True, allow_nan=False).encode()


class Options(Frozen):
    type: Literal["executive", "technical", "forensic"]
    profile: Literal["redacted", "detailed"]
    summary: bool
    verify_evidence: bool

    @property
    def fingerprint(self):
        return sha(
            canonical(
                dict(
                    template=1,
                    details=DETAIL_LIMIT,
                    summary_rows=SUMMARY_LIMIT,
                    **self.model_dump(),
                )
            )
        )


class Manifest(Frozen):
    schema_version: Literal["1"]
    report_id: Identity
    generated_utc: datetime
    logsentinel: str = Field(pattern=r"^[0-9][0-9a-zA-Z.+-]{0,47}$")
    case_id: Identity
    run_id: Identity
    options: Options
    config_sha256: Digest
    pdf_sha256: Digest
    pdf_bytes: int = Field(gt=0, le=PDF_LIMIT)
    pages: int = Field(gt=0, le=PAGE_LIMIT)
    evidence: dict[Digest, Check] = Field(min_length=1, max_length=SOURCE_LIMIT)
    ml_history: dict[Literal["training", "calibration"], tuple[Digest, ...]]
    omitted: dict[Section, PositiveInt]
    scope: Literal["bounded summary", "all scoped rows"]

    @model_validator(mode="after")
    def consistent(self) -> Self:
        offset = self.generated_utc.utcoffset()
        if (
            offset is None
            or offset.total_seconds() != 0
            or self.config_sha256 != self.options.fingerprint
            or bool(self.omitted) != (self.scope == "bounded summary")
            or any(
                (v == "stored only") == self.options.verify_evidence for v in self.evidence.values()
            )
        ):
            raise ValueError("inconsistent reference")
        return self

    def encode(self):
        return canonical(self.model_dump(mode="json"))


@dataclass(frozen=True)
class Bundle:
    pdf: bytes
    reference: bytes
    info: Manifest


def pack(s: Snapshot, uid: str, stamp: str, pdf: bytes, pages: int) -> Bundle:
    req = s.request
    opt = Options.model_validate(req.model_dump(include=set(Options.model_fields)))
    info = Manifest(
        schema_version="1",
        report_id=uid,
        generated_utc=datetime.fromisoformat(stamp),
        logsentinel=version("logsentinel"),
        case_id=req.case_id,
        run_id=req.run_id,
        options=opt,
        config_sha256=opt.fingerprint,
        pdf_sha256=sha(pdf),
        pdf_bytes=len(pdf),
        pages=pages,
        evidence={r["digest"]: r["verification"] for r in s.sources},
        ml_history=s.run["model"]["history"] if s.run["model"] else {},
        omitted=s.omitted,
        scope="bounded summary" if s.omitted else "all scoped rows",
    )
    return Bundle(pdf, info.encode(), info)


def validate(pdf: bytes, reference: bytes) -> Manifest:
    if len(reference) > MANIFEST_LIMIT or len(pdf) > PDF_LIMIT:
        raise ReportError("artifact_limit")
    try:
        info = Manifest.model_validate_json(reference)
    except ValueError:
        raise ReportError("invalid_manifest") from None
    if (
        reference != info.encode()
        or len(pdf) != info.pdf_bytes
        or sha(pdf) != info.pdf_sha256
        or not pdf.startswith(b"%PDF-")
        or not pdf.rstrip().endswith(b"%%EOF")
    ):
        raise ReportError("integrity_mismatch")
    return info


def verify(pdf: Path, manifest: Path) -> Manifest:
    if pdf.parent != manifest.parent or pdf.name != PDF or manifest.name != REFERENCE:
        raise ReportError("unexpected_paths")
    with (
        evidence(pdf, Limits(file_bytes=PDF_LIMIT)) as document,
        evidence(manifest, Limits(file_bytes=MANIFEST_LIMIT)) as meta,
    ):
        result = validate(b"".join(document.chunks), b"".join(meta.chunks))
    verify_binding(manifest, meta)
    verify_binding(pdf, document)
    return result
