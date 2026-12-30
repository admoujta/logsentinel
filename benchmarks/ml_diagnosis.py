"""Reproduce Phase 6 forest behavior on development only, without fitting to grades."""

import tempfile
from collections import Counter
from pathlib import Path

import numpy as np
from ml_data import PATTERNS, write

from logsentinel.ml.config import MLConfig
from logsentinel.ml.features import NAMES, extract
from logsentinel.ml.sources import verified
from logsentinel.ml.training import calibrate, fit


def diagnose(root: Path) -> None:
    cfg = MLConfig()
    a, b, c = (root / f"{i}.jsonl" for i in range(3))
    write(a, "training")
    write(b, "calibration")
    origins = write(c, "development")
    with verified([a], [b], [c], cfg) as (training, calibration, case, _, _):
        history = {}
        train = extract(training.rows, cfg, history, fit=True)
        valid = extract(calibration.rows, cfg, history, fit=False)
        dev = extract(case.rows, cfg, history, fit=False)
        model = fit(train, cfg)
        cutoff, _ = calibrate(model, valid, cfg)
        reference, _ = model.scores(valid)
        scores, scaled = model.scores(dev)
        _, learned = model.scores(train)
        bounded = np.clip(scaled, learned.min(axis=0), learned.max(axis=0))
        difference = np.abs(scores + model.forest.score_samples(bounded))
        splits = Counter(
            i for tree in model.forest.estimators_ for i in tree.tree_.feature if i >= 0
        )

    print("cutoff", cutoff, "maximum absolute score change after clipping", difference.max())
    for rows in (train, valid, dev):
        print("established profiles", Counter(w.established for w in rows))
    print("feature, training min/max, development min/max, split count")
    for i, name in enumerate(NAMES):
        print(name, end=" ")
        for rows in (train, dev):
            values = [w.values[i] for w in rows]
            print(min(values), max(values), end=" ")
        print(splits[i])
    print("highest calibration scores and raw features")
    for i in np.argsort(-reference, kind="stable")[:5]:
        print(reference[i], valid[i].values)
    print("development scenario, score, exceeds cutoff")
    for i in np.argsort(-scores, kind="stable"):
        (index,) = {origins[n] for n in dev[i].ordinals}
        print(PATTERNS["development"][index], scores[i], scores[i] > cutoff)


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as directory:
        diagnose(Path(directory).resolve())
