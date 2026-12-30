from pathlib import Path

import pytest
from pydantic import ValidationError

from logsentinel.evidence import IngestionError
from logsentinel.risk.config import RiskConfig, Thresholds, load_config
from logsentinel.risk.models import Contribution, Factors


def test_reference_policy_and_canonical_identity():
    cfg = load_config(Path("configs/risk.toml"))
    assert cfg == RiskConfig()
    one = RiskConfig(critical_assets=["lab", "test"])
    two = RiskConfig(
        critical_assets=("test", "lab"),
        correlation={"enabled_strategies": cfg.correlation.enabled_strategies[::-1]},
    )
    assert one.policy_id == two.policy_id != cfg.policy_id
    with pytest.raises(ValidationError):
        cfg.thresholds.high = 50


@pytest.mark.parametrize(
    "raw",
    [
        b"unknown=1",
        b"frequency_saturation=0",
        b"frequency_saturation=11",
        b"frequency_saturation=true",
        b"max_assessments=200001",
        b"max_assessments=0",
        b"weights.severity=39",
        b"weights.context=-1",
        b"weights.frequency=20.0",
        b"weights.correlation=nan",
        b"thresholds.medium=inf",
        b"thresholds.medium=0",
        b"thresholds.high=80",
        b"thresholds.critical=101",
        b"correlation.max_total_bytes=-1",
        b'critical_assets=["x", "x"]',
        b'sensitive_accounts=["  "]',
        b'sensitive_accounts="x"',
        b"critical_assets=[1]",
        b"#" * 65537,
        b"\xff",
        b"[[",
    ],
)
def test_invalid_config(tmp_path, raw):
    path = tmp_path / "policy.toml"
    path.write_bytes(raw)
    with pytest.raises(IngestionError, match="^invalid_risk_config$"):
        load_config(path)


def test_bands_and_factor_bounds():
    thresholds = Thresholds()
    assert [thresholds.classify(i) for i in range(101)] == (
        ["LOW"] * 30 + ["MEDIUM"] * 30 + ["HIGH"] * 20 + ["CRITICAL"] * 21
    )
    assert Thresholds(critical=100).classify(99) == "HIGH"
    with pytest.raises(ValidationError):
        Contribution(points=1, maximum=0, explanation="outside budget")
    zero = Contribution(points=0, maximum=0, explanation="disabled")
    with pytest.raises(ValidationError):
        Factors(severity=zero, correlation=zero, frequency=zero, context=zero)
