"""Process-local fitting and calibration. No model serialization."""

from dataclasses import dataclass

import numpy as np
from sklearn.ensemble import IsolationForest
from sklearn.svm import OneClassSVM

from logsentinel.detection.windows import IncompleteAnalysis
from logsentinel.ml.config import MLConfig
from logsentinel.ml.features import BEHAVIOR, Window
from logsentinel.ml.preprocessing import Scaling, fit_scaling, matrix


@dataclass(frozen=True)
class Fitted:
    forest: IsolationForest
    scaling: Scaling

    def scores(self, windows: list[Window]) -> tuple[np.ndarray, np.ndarray]:
        scaled = self.scaling.transform(matrix(windows))
        scores = -self.forest.score_samples(scaled)
        if not np.isfinite(scores).all() or (scores < 0).any() or (scores > 1).any():
            raise IncompleteAnalysis("invalid_model_output")
        return scores, scaled


def fit(windows: list[Window], cfg: MLConfig) -> Fitted:
    if len(windows) < 32:
        raise IncompleteAnalysis("insufficient_training")
    data = matrix(windows)
    scaling = fit_scaling(data)
    estimator = IsolationForest(
        n_estimators=cfg.trees,
        max_samples=min(cfg.sample_size, len(data)),
        random_state=cfg.seed,
        contamination="auto",
        max_features=1.0,
        bootstrap=False,
        n_jobs=1,
    )
    estimator.fit(scaling.transform(data))
    return Fitted(estimator, scaling)


@dataclass(frozen=True)
class Boundary:
    estimator: OneClassSVM
    scaling: Scaling

    def scores(self, windows: list[Window]) -> tuple[np.ndarray, np.ndarray]:
        scaled = self.scaling.transform(matrix(windows, len(BEHAVIOR)))
        scores = -self.estimator.score_samples(scaled)
        if not np.isfinite(scores).all():
            raise IncompleteAnalysis("invalid_model_output")
        return scores, scaled


def fit_boundary(windows: list[Window]) -> Boundary:
    if len(windows) < 32:
        raise IncompleteAnalysis("insufficient_training")
    if len(windows) > 1024:
        raise IncompleteAnalysis("max_svm_training")
    data = matrix(windows, len(BEHAVIOR))
    scaling = fit_scaling(data)
    model = OneClassSVM(kernel="rbf", gamma="scale", nu=0.05, cache_size=32, max_iter=10000)
    model.fit(scaling.transform(data))
    if model.fit_status_:
        raise IncompleteAnalysis("nonconvergence")
    return Boundary(model, scaling)


def calibrate(
    model: Fitted | Boundary, windows: list[Window], cfg: MLConfig
) -> tuple[float, float]:
    if len(windows) < 8:
        raise IncompleteAnalysis("insufficient_calibration")
    scores, scaled = model.scores(windows)
    statistical = np.abs(scaled).max(axis=1)
    thresholds = np.percentile([scores, statistical], cfg.percentile, axis=1, method="higher")
    return (float(thresholds[0]) if cfg.threshold is None else cfg.threshold, float(thresholds[1]))
