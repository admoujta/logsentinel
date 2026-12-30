import json
from datetime import datetime

import pytest
from benchmarks.ml_cohorts import MANIFEST, PLAN, generate


def test_study_partition_and_identity_isolation(tmp_path):
    manifest = json.loads(MANIFEST.read_text())
    observed = set()
    last = None
    for role in PLAN:
        info = generate(tmp_path, role)
        assert info == manifest[role]
        rows = [json.loads(s) for s in (tmp_path / f"{role}.jsonl").read_text().splitlines()]
        assert len(rows) == info["events"] + info["history"]
        stamps = [datetime.fromisoformat(r["timestamp"]) for r in rows]
        assert last is None or last < min(stamps)
        last = max(stamps)
        n = info["history"]
        assert max(stamps[:n]) < min(stamps[n:])
        assert all(
            set(r) == {"timestamp", "host", "user", "source_ip", "action", "outcome"} for r in rows
        )
        identities = {r[key] for key in ("user", "host", "source_ip") for r in rows if r[key]}
        assert observed.isdisjoint(identities)
        observed.update(identities)
        prior = {r["source_ip"] for r in rows[:n]}
        targets = {r["source_ip"] for r in rows[n:]}
        assert prior & targets and targets - prior


@pytest.mark.parametrize("method", ["robust", "forest", "lof", "svm"])
def test_calibration_ignores_later_population(method):
    np = pytest.importorskip("numpy")
    study = pytest.importorskip("benchmarks.ml_study")
    x = np.arange(240, dtype=float).reshape(80, 3)
    a, first, *_ = study.score(x[:48], x[48:64], x[64:], method)
    b, second, *_ = study.score(x[:48], x[48:64], np.vstack([x[64:], x * 1000]), method)
    assert np.array_equal(a, b) and np.allclose(first, second[:16])
    with pytest.raises(ValueError, match="budget"):
        study.score(np.tile(x, (13, 1)), x, x, method)


def test_study_keeps_every_rule(tmp_path):
    study = pytest.importorskip("benchmarks.ml_study")
    result = study.run(tmp_path, "development", "robust", "behavior")
    assert result["findings"] > 0 and 0 < result["established"] < result["windows"]
    for level in study.LEVELS:
        for key in ("tp", "fp"):
            assert result[str(level)]["hybrid"][key] >= result["rules"][key]
