import json
from dataclasses import replace
from pathlib import Path

import pytest
from typer.testing import CliRunner

from logsentinel.cli import app
from logsentinel.detection.windows import IncompleteAnalysis
from logsentinel.ml.config import BehaviorConfig, load_config
from logsentinel.ml.evaluation import decisions
from logsentinel.ml.features import BEHAVIOR, behavior
from logsentinel.ml.hybrid import analyze
from logsentinel.risk.engine import assess

np = pytest.importorskip("numpy")
study = pytest.importorskip("benchmarks.ml_study")
training = pytest.importorskip("logsentinel.ml.training")
POLICY = Path("configs/ml-svm.toml")


def test_boundary_reproduces_independent_experiment(tmp_path):
    windows, rules, count = study.prepare(tmp_path, "development")
    manifest = json.loads(study.MANIFEST.read_text())
    paths = []
    # The selected projection has no history columns. Compare exactly the target records.
    for role in ("training", "calibration", "development"):
        lines = (tmp_path / f"{role}.jsonl").read_bytes().splitlines(keepends=True)
        path = tmp_path / f"{role}-targets.jsonl"
        path.write_bytes(b"".join(lines[manifest[role]["history"] :]))
        paths.append(path)
    a, b, c = paths
    cfg = load_config(POLICY)
    assert cfg == BehaviorConfig()
    result = analyze([a], [c], calibration=[b], config=cfg)
    cutoffs, scores, *_ = study.score(
        *(study.project(study.matrix(w), "behavior") for w in windows), "svm"
    )
    assert result.model.threshold == cutoffs[-1]
    assert result.model.features == BEHAVIOR
    assert "svm" in decisions(result, [0] * len(result.windows))
    assert [w.score for w in result.windows] == pytest.approx(scores)
    assert result.risk == assess([c]) and len(result.findings) == count
    assert [bool(w.finding_ids) for w in result.windows] == [r for r, _ in rules]
    assert sorted(f.finding_id for f in result.findings) == sorted(
        uid for w in result.windows for uid in w.finding_ids
    )
    assert all(d.feature in BEHAVIOR for w in result.windows for d in w.deviations)
    args = [
        "ml",
        "analyze",
        "--train-input",
        str(a),
        "--calibration-input",
        str(b),
        "--input",
        str(c),
        "--config",
        str(POLICY),
    ]
    human = CliRunner().invoke(app, args)
    assert human.exit_code == 0 and "Experimental One-Class SVM" in human.stdout
    exported = CliRunner().invoke(app, [*args, "--json"])
    data = json.loads(exported.stdout)
    assert exported.exit_code == 0 and data["complete"]
    assert data["model"]["model_id"] == result.model.model_id
    assert data["model"]["support_vectors"] > 0
    assert all(w["schema_id"] == "failure-behavior/1.0" for w in data["windows"])


def test_boundary_failures(tmp_path, monkeypatch):
    windows, _, _ = study.prepare(tmp_path, "development")
    rows = [replace(w, values=behavior(w.values)) for w in windows[0]]
    for sample, error in [(rows[:31], "insufficient_training"), (rows * 2, "max_svm_training")]:
        with pytest.raises(IncompleteAnalysis, match=error):
            training.fit_boundary(sample)
    model = training.fit_boundary(rows)
    monkeypatch.setattr(model.estimator, "score_samples", lambda x: np.array([np.nan]))
    with pytest.raises(IncompleteAnalysis, match="invalid_model_output"):
        model.scores(rows[:1])

    def failed(self, x):
        self.fit_status_ = 1

    monkeypatch.setattr(training.OneClassSVM, "fit", failed)
    with pytest.raises(IncompleteAnalysis, match="nonconvergence"):
        training.fit_boundary(rows)


@pytest.mark.parametrize(
    "bad",
    [
        "percentile=99.0",
        "window_minutes=5.0",
        "threshold=0.5",
        "percentile=95",
        "trees=10",
        "seed=1",
        "sample_size=16",
    ],
)
def test_boundary_rejects_policy_drift(tmp_path, bad):
    from logsentinel.evidence import IngestionError

    path = tmp_path / "policy.toml"
    path.write_text('algorithm="behavior_svm"\n' + bad)
    with pytest.raises(IngestionError, match="invalid_ml_config"):
        load_config(path)
