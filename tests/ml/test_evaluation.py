import math
import tomllib
from pathlib import Path

import pytest
from benchmarks.ml_data import PATTERNS, write

from logsentinel.ml.evaluation import Decision, decisions, measure
from logsentinel.ml.hybrid import analyze


def test_metrics_ties_and_undefined():
    rows = [Decision(g, s >= 2, (s,)) for g, s in [(3, 3), (0, 2), (2, 2), (1, 1), (0, 0)]]
    values = measure(rows)
    assert values["ap"] == pytest.approx((1 + 2 / 3) / 2)
    assert values["pairwise"] == pytest.approx(7 / 9)
    assert values["precision5"] == 0.4
    assert values["ndcg5"] == pytest.approx(
        (7 + 1.5 + 1 / math.log2(5)) / (7 + 3 / math.log2(3) + 0.5)
    )
    assert values["fpr"] == pytest.approx(1 / 3) and values["fnr"] == 0
    assert values["f1"] == 0.8
    empty = measure([Decision(0, False, (0,))])
    for key in ("precision", "recall", "f1", "ap", "pairwise", "precision5", "ndcg5", "fnr"):
        assert empty[key] is None
    for bad in (Decision(-1, False, (0,)), Decision(1, True, (math.inf,))):
        with pytest.raises(ValueError):
            measure([bad])


@pytest.mark.parametrize("split", ["development", "holdout", "adversarial"])
def test_comparison(tmp_path, split):
    pytest.importorskip("sklearn")
    from sklearn.metrics import average_precision_score

    a, b, c = [tmp_path / f"{n}.jsonl" for n in ("training", "calibration", split)]
    write(a, "training")
    write(b, "calibration")
    origins = write(c, split)
    labels = tomllib.loads(Path("tests/fixtures/ml/priority.toml").read_text())[split]
    assert len(labels) == len(PATTERNS[split])
    case = analyze([a], [c], calibration=[b])
    assert case.model.fit_windows == 320 and case.model.calibration_windows == 80
    assert case.model.effective_samples == 256
    print(split, len(case.windows), case.model.threshold, case.model.statistical_threshold)
    indices = []
    for w in case.windows:
        (idx,) = {origins[i] for i in w.ordinals}
        indices.append(idx)
    assert sorted(set(indices)) == list(range(len(labels)))
    grades = [labels[i] for i in indices]
    names = [PATTERNS[split][i] for i in indices]
    for name, rows in decisions(case, grades).items():
        result = measure(rows)
        assert sum(result[k] for k in ("tp", "fp", "tn", "fn")) == len(indices)
        ranks = {v: i for i, v in enumerate(sorted({r.rank for r in rows}))}
        assert result["ap"] == pytest.approx(
            average_precision_score([g >= 2 for g in grades], [ranks[r.rank] for r in rows])
        )
        print(name, {k: round(v, 5) if isinstance(v, float) else v for k, v in result.items()})
        print(
            "FP",
            [n for n, r in zip(names, rows, strict=True) if r.alert and r.grade < 2],
            "FN",
            [n for n, r in zip(names, rows, strict=True) if not r.alert and r.grade >= 2],
        )
        if name == "hybrid":
            print(
                "top",
                [
                    (n, r.grade)
                    for n, r in sorted(
                        zip(names, rows, strict=True), key=lambda pair: pair[1].rank, reverse=True
                    )[:5]
                ],
            )


def test_contamination_changes_recipe_and_predictions(tmp_path):
    pytest.importorskip("sklearn")
    a, b, c, d = [tmp_path / f"{i}.jsonl" for i in range(4)]
    write(a, "training")
    write(b, "calibration")
    write(c, "development")
    write(d, "training", contaminated=True)
    clean = analyze([a], [c], calibration=[b])
    dirty = analyze([d], [c], calibration=[b])
    assert clean.model.model_id != dirty.model.model_id
    assert clean.risk == dirty.risk
    assert [w.score for w in clean.windows] != [w.score for w in dirty.windows]
    print(
        "poison probe",
        clean.model.threshold,
        dirty.model.threshold,
        sum(w.anomaly_id is not None for w in clean.windows),
        sum(w.anomaly_id is not None for w in dirty.windows),
    )
