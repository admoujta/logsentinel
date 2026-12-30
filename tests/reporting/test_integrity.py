import json

import pytest

from logsentinel.evidence import IngestionError
from logsentinel.reporting.integrity import (
    MANIFEST_LIMIT,
    PDF,
    REFERENCE,
    canonical,
    pack,
    validate,
    verify,
)
from logsentinel.reporting.models import ReportError
from logsentinel.reporting.snapshots import snapshot
from logsentinel.storage.migrations import now


def test_reference_and_substitution(sample):
    path, req, _ = sample
    bundle = pack(snapshot(path, req), "1" * 32, now(), b"%PDF-test\n%%EOF", 1)
    pdf = path.parent / PDF
    ref = path.parent / REFERENCE
    pdf.write_bytes(bundle.pdf)
    with pytest.raises(IngestionError):
        verify(pdf, ref)
    ref.write_bytes(bundle.reference)
    assert verify(pdf, ref) == bundle.info
    with pytest.raises(ReportError):
        verify(pdf, path)
    with pytest.raises(ReportError):
        validate(bundle.pdf, b" " * (MANIFEST_LIMIT + 1))
    for data in [
        b"{}",
        b"[",
        bundle.reference + b" ",
        b'{"schema_version":"1",' + bundle.reference[1:],
    ]:
        with pytest.raises(ReportError):
            validate(bundle.pdf, data)
    for field, value in (
        ("schema_version", "2"),
        ("pdf_bytes", 12),
        ("path", "/private"),
        ("config_sha256", "0" * 64),
        ("scope", "bounded summary"),
        ("generated_utc", "2026-01-01T00:00:00+09:00"),
    ):
        with pytest.raises(ReportError):
            validate(bundle.pdf, canonical(json.loads(bundle.reference) | {field: value}))
    pdf.write_bytes(bundle.pdf.replace(b"test", b"fake"))
    with pytest.raises(ReportError):
        verify(pdf, ref)
    ref.unlink()
    ref.symlink_to(path)
    with pytest.raises(IngestionError):
        verify(pdf, ref)
