"""Offline window-level comparisons. Labels are never part of the analysis service."""

import math
from collections import Counter
from dataclasses import dataclass
from itertools import groupby

from logsentinel.ml.hybrid import Report


@dataclass(frozen=True, slots=True)
class Decision:
    grade: int
    alert: bool
    rank: tuple[float, ...]


def decisions(report: Report, grades: list[int]) -> dict[str, list[Decision]]:
    """Link existing risk by finding ID without adding points for repeated triggers."""
    risk = {uid: a.score for a in report.risk.assessments for uid in a.finding_ids}
    method = "svm" if report.model.algorithm == "OneClassSVM/1.0" else "forest"
    methods = {key: [] for key in ("rules", "statistical", method, "hybrid")}
    for w, grade in zip(report.windows, grades, strict=True):
        rule = bool(w.finding_ids)
        priority = max((risk[uid] for uid in w.finding_ids), default=0)
        ml = w.score > w.threshold
        methods["rules"].append(Decision(grade, rule, (rule, priority)))
        methods["statistical"].append(
            Decision(
                grade,
                w.statistical_score > report.model.statistical_threshold,
                (w.statistical_score,),
            )
        )
        methods[method].append(Decision(grade, ml, (w.score,)))
        methods["hybrid"].append(
            Decision(grade, rule or ml, (rule or ml, rule and ml, priority, w.score))
        )
    return methods


def _ratio(num: float, den: int) -> float | None:
    return num / den if den else None


def measure(rows: list[Decision]) -> dict[str, float | int | None]:
    """Pool equal ranks for average precision and use stable queue order for review metrics."""
    if any(
        type(r.grade) is not int
        or not 0 <= r.grade <= 3
        or not r.rank
        or any(not math.isfinite(v) for v in r.rank)
        for r in rows
    ):
        raise ValueError("invalid evaluation row")
    ordered = sorted(rows, key=lambda r: r.rank, reverse=True)
    matrix = Counter((r.grade >= 2, r.alert) for r in rows)
    tp, fp, tn, fn = (
        matrix[True, True],
        matrix[False, True],
        matrix[False, False],
        matrix[True, False],
    )
    seen = positives = 0
    area = 0.0
    for _, block in groupby(ordered, key=lambda r: r.rank):
        gained = 0
        for r in block:
            seen += 1
            gained += r.grade >= 2
        positives += gained
        area += gained * positives / seen
    grades = [r.grade for r in ordered]
    above = Counter()
    correct = wrong = 0
    for grade in grades:
        wrong += sum(above[g] for g in range(grade))
        correct += sum(above[g] for g in range(grade + 1, 4))
        above[grade] += 1

    def gain(order):
        return sum((2**g - 1) / math.log2(i + 2) for i, g in enumerate(order[:5]))

    ideal = gain(sorted(grades, reverse=True))
    return dict(
        tp=tp,
        fp=fp,
        tn=tn,
        fn=fn,
        precision=_ratio(tp, tp + fp),
        recall=_ratio(tp, tp + fn),
        f1=_ratio(2 * tp, 2 * tp + fp + fn),
        fpr=_ratio(fp, fp + tn),
        fnr=_ratio(fn, tp + fn),
        ap=_ratio(area, positives),
        pairs=correct + wrong,
        inversions=wrong,
        pairwise=_ratio(correct, correct + wrong),
        precision5=sum(g >= 2 for g in grades[:5]) / 5 if len(grades) >= 5 else None,
        ndcg5=gain(grades) / ideal if ideal else None,
    )
