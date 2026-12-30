"""Training-only robust statistics and a shared finite numeric representation."""

from dataclasses import dataclass

import numpy as np

from logsentinel.detection.windows import IncompleteAnalysis
from logsentinel.ml.features import NAMES, Window


def matrix(windows: list[Window], width: int = len(NAMES)) -> np.ndarray:
    data = np.asarray([w.values for w in windows], dtype=np.float64)
    if data.shape != (len(windows), width) or not np.isfinite(data).all() or (data < 0).any():
        raise IncompleteAnalysis("invalid_features")
    return data


@dataclass(frozen=True)
class Scaling:
    median: np.ndarray
    center: np.ndarray
    spread: np.ndarray

    def transform(self, data: np.ndarray) -> np.ndarray:
        return (np.log1p(data) - self.center) / self.spread


def fit_scaling(data: np.ndarray) -> Scaling:
    if not np.ptp(data, axis=0).any():
        raise IncompleteAnalysis("constant_training_data")
    lower, center, upper = np.percentile(np.log1p(data), [25, 50, 75], axis=0)
    return Scaling(np.median(data, axis=0), center, np.maximum(upper - lower, 0.1))
