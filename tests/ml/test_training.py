from dataclasses import replace

import pytest

from logsentinel.detection.windows import IncompleteAnalysis
from logsentinel.ml.config import MLConfig
from logsentinel.ml.features import NAMES, extract
from logsentinel.ml.models import ModelCard, Source

from .test_features import event

np = pytest.importorskip("numpy")
training = pytest.importorskip("logsentinel.ml.training")
inference = pytest.importorskip("logsentinel.ml.inference")


def samples():
    rows = [
        event(i * 300 + j, i * 10 + j + 1, outcome="success" if j == 0 else "failure")
        for i in range(50)
        for j in range(1 + i % 4)
    ]
    return extract(rows, MLConfig(), {}, fit=True)


def test_actual_forest_and_calibration():
    from sklearn.ensemble import IsolationForest

    cfg = MLConfig(trees=12)
    rows = samples()
    model = training.fit(rows[:40], cfg)
    assert isinstance(model.forest, IsolationForest)
    assert len(model.forest.estimators_) == 12 and model.forest.max_samples_ == 40
    assert model.forest.n_features_in_ == len(NAMES)
    assert model.scaling.median[0] == 1.5
    assert model.scaling.spread[8] == 0.1
    scores, scaled = model.scores(rows[40:])
    assert np.ptp(scores) > 0
    assert np.array_equal(scores, -model.forest.score_samples(scaled))
    assert np.array_equal(scores, training.fit(rows[:40], cfg).scores(rows[40:])[0])
    assert training.calibrate(model, rows[40:], cfg) == (max(scores), np.abs(scaled).max())
    assert training.calibrate(model, rows[40:], MLConfig(threshold=0))[0] == 0


def test_score_boundary_and_explanation():
    cfg = MLConfig(trees=10)
    rows = samples()
    model = training.fit(rows[:40], cfg)
    source = Source(sha256="a" * 64, format="jsonl", records=500, duplicates=0)
    scores, scaled = model.scores(rows[-1:])
    card = ModelCard(
        config=cfg,
        python="test",
        numpy="test",
        scipy="test",
        sklearn="test",
        training=(source,),
        calibration=(),
        last_fit_bucket=rows[39].start,
        first_calibration_bucket=rows[40].start,
        last_calibration_bucket=rows[48].start,
        fit_windows=40,
        calibration_windows=9,
        profiles=3,
        effective_samples=40,
        threshold=float(scores[0]),
        statistical_threshold=0,
    )
    (item,) = inference.infer(model, card, rows[-1:], (), (source,))
    assert item.anomaly_id is None and item.signal == "neither"
    changed = card.model_copy(update={"threshold": 0.0})
    (item,) = inference.infer(model, changed, rows[-1:], (), (source,))
    assert item.anomaly_id and item.signal == "ml_only" and card.model_id != changed.model_id
    top = item.deviations[0]
    index = int(np.argmax(abs(scaled[0])))
    assert top.feature == NAMES[index] and top.scaled_delta == scaled[0, index]
    assert top.training_median == model.scaling.median[index]


def test_insufficient_constant_and_invalid_data(monkeypatch):
    rows = samples()
    cfg = MLConfig(trees=10)
    with pytest.raises(IncompleteAnalysis, match="insufficient_training"):
        training.fit(rows[:31], cfg)
    with pytest.raises(IncompleteAnalysis, match="constant_training_data"):
        training.fit([rows[0]] * 32, cfg)
    for bad in (float("inf"), float("nan"), -1):
        with pytest.raises(IncompleteAnalysis, match="invalid_features"):
            training.fit([replace(rows[0], values=(bad,) * len(NAMES))] * 32, cfg)
    model = training.fit(rows, cfg)
    with pytest.raises(IncompleteAnalysis, match="insufficient_calibration"):
        training.calibrate(model, rows[:7], cfg)
    monkeypatch.setattr(model.forest, "score_samples", lambda _: np.array([np.nan]))
    with pytest.raises(IncompleteAnalysis, match="invalid_model_output"):
        model.scores(rows[:1])
