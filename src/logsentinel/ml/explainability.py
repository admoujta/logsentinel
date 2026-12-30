"""Report marginal training deviations without attributing individual tree decisions."""

from collections.abc import Sequence

from logsentinel.ml.features import NAMES, Window
from logsentinel.ml.models import Deviation


def describe(
    window: Window, median: Sequence[float], scaled: Sequence[float], names: tuple[str, ...] = NAMES
) -> tuple[Deviation, ...]:
    order = sorted(range(len(names)), key=lambda i: -abs(scaled[i]))
    return tuple(
        Deviation(
            feature=names[i],
            observed=window.values[i],
            training_median=float(median[i]),
            scaled_delta=float(scaled[i]),
        )
        for i in order[:3]
        if scaled[i] != 0
    )
