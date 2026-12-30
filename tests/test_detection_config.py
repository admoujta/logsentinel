from pathlib import Path

import pytest

from logsentinel.detection.config import DetectionConfig, load_config
from logsentinel.evidence import IngestionError


def test_sample_config_and_partial_override(tmp_path):
    path = Path(__file__).resolve().parents[1] / "configs/rules.toml"
    assert load_config(path) == DetectionConfig()
    custom = tmp_path / "rules.toml"
    custom.write_text('[LS-002]\nenabled=false\n[LS-003]\nseverity="critical"')
    cfg = load_config(custom)
    assert "LS-002" not in cfg.enabled
    assert cfg.recovery.threshold == 3 and cfg.recovery.severity == "critical"
    assert cfg.spray.window_seconds == 300


@pytest.mark.parametrize(
    "bad",
    [
        "extra=1",
        "[LS-007]",
        "[LS-001]\nthreshold=true",
        "[LS-002]\nwindow_seconds=0",
        '[LS-003]\nseverity="severe"',
        '[LS-004]\ntimezone="Bad/Zone"',
        '[LS-004]\nstart="0800"',
        '[LS-004]\nstart="18:00"',
        "max_events=0",
        "max_groups=-1",
        "max_references=101",
        "max_findings=0",
        "[broken",
        "x" * 65537,
    ],
)
def test_bad_settings(tmp_path, bad):
    path = tmp_path / "settings.toml"
    path.write_text(bad)
    with pytest.raises(IngestionError, match="^invalid_config$"):
        load_config(path)


def test_reject_offset_in_wall_clock(tmp_path):
    path = tmp_path / "bad.toml"
    path.write_text('[LS-004]\nstart="08:00+01:00"')
    with pytest.raises(IngestionError):
        load_config(path)


def test_config_requires_table():
    from pydantic import ValidationError

    with pytest.raises(ValidationError):
        DetectionConfig.model_validate([])
