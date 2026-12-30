from pathlib import Path

import pytest
from pydantic import ValidationError

from logsentinel.correlation.config import CorrelationConfig, load_config
from logsentinel.evidence import IngestionError


def test_reference_defaults():
    settings = load_config(Path("configs/correlation.toml"))
    assert settings == CorrelationConfig()
    with pytest.raises(ValidationError):
        settings.max_files = 0


@pytest.mark.parametrize(
    "bad",
    [
        b"window_seconds = true",
        b"max_files=0",
        b'max_total_events="42"',
        b"max_evidence_references=301",
        b"max_findings_per_incident=4",
        b'enabled_strategies=["LC-001"]',
        b'enabled_strategies=["LC-001","LC-001"]',
        b'enabled_strategies=["LC-001","LC-003","LC-004","LC-005"]',
        b'enabled_strategies=["LC-099"]',
        b'required_context="ip"',
        b'other="sensitive"',
        b"\xff",
        b"[",
        b"#" * 65537,
    ],
)
def test_invalid_settings(tmp_path, bad):
    path = tmp_path / "settings.toml"
    path.write_bytes(bad)
    with pytest.raises(IngestionError, match="^invalid_correlation_config$"):
        load_config(path)
