"""Run one bounded, synthetic-only Phase 6.1 comparison per fresh process."""

import argparse
import hashlib
import json
import resource
import sys
import tempfile
from collections import Counter
from pathlib import Path
from time import perf_counter

import numpy as np
from benchmarks.ml_cohorts import MANIFEST, generate
from sklearn.ensemble import IsolationForest
from sklearn.metrics import average_precision_score
from sklearn.neighbors import LocalOutlierFactor
from sklearn.svm import OneClassSVM

from logsentinel.ml.config import MLConfig
from logsentinel.ml.evaluation import Decision, measure
from logsentinel.ml.features import extract
from logsentinel.ml.hybrid import _rules
from logsentinel.ml.preprocessing import fit_scaling, matrix
from logsentinel.ml.sources import verified

METHODS = ("robust", "forest", "lof", "svm")
VIEWS = ("original", "count", "behavior", "history")
LEVELS = (90, 95, 99)
LOCK = Path("benchmarks/ml_selection.json")


def project(data, view):
    if view == "original":
        return data
    if view == "count":
        return data[:, :1]
    failures, _, ratio, accounts, peers, _, gap = data[:, :7].T
    focused = np.column_stack(
        (failures, ratio, failures * gap, failures * accounts, failures * np.maximum(peers - 1, 0))
    )
    return focused if view == "behavior" else np.column_stack((focused, data[:, 9:]))


def score(train, valid, case, method):
    if not 32 <= len(train) <= 1024 or not 8 <= len(valid) <= 1024 or not 1 <= len(case) <= 2048:
        raise ValueError("study budget")
    start = perf_counter()
    scale = fit_scaling(train)
    X = scale.transform(train)
    estimator = {
        "forest": IsolationForest(
            n_estimators=100, max_samples=min(len(train), 256), random_state=42, n_jobs=1
        ),
        "lof": LocalOutlierFactor(n_neighbors=20, novelty=True, algorithm="kd_tree", n_jobs=1),
        "svm": OneClassSVM(kernel="rbf", gamma="scale", nu=0.05, cache_size=32, max_iter=10000),
        "robust": None,
    }[method]
    if estimator is not None:
        estimator.fit(X)
        if getattr(estimator, "fit_status_", 0):
            raise ValueError("nonconvergence")

    def predict(rows):
        values = scale.transform(rows)
        scores = (
            np.abs(values).max(axis=1) if estimator is None else -estimator.score_samples(values)
        )
        if not np.isfinite(scores).all():
            raise ValueError("nonfinite prediction")
        return scores

    thresholds = np.percentile(predict(valid), LEVELS, method="higher")
    fitted = perf_counter()
    scores = predict(case)
    return thresholds, scores, fitted - start, perf_counter() - fitted


def prepare(root, role):
    manifest = json.loads(MANIFEST.read_text())
    roles = ("training", "calibration", role)
    paths = []
    for name in roles:
        if generate(root, name) != manifest[name]:
            raise ValueError("cohort drift")
        paths.append([root / f"{name}.jsonl"])
    cfg = MLConfig()
    with verified(*paths, cfg) as (train, valid, case, inputs, _):
        windows = []
        for part, name in zip((train, valid, case), roles, strict=True):
            support = manifest[name]["history"]
            prior = part.rows[:support]
            targets = part.rows[support:]
            profiles = {}
            if max(o.timestamp for _, o in prior) >= min(o.timestamp for _, o in targets):
                raise ValueError("history overlap")
            extract(prior, cfg, profiles, fit=True)
            windows.append(extract(targets, cfg, profiles, fit=False))
        risk, findings = _rules(inputs, case.sources)
        priority = {uid: a.score for a in risk.assessments for uid in a.finding_ids}
        triggers = {}
        for f in findings:
            n = f.record_references[-1]
            triggers[n] = max(triggers.get(n, 0), priority[f.finding_id])
        rules = []
        for w in windows[-1]:
            linked = [triggers.pop(n) for n in w.ordinals if n in triggers]
            rules.append((bool(linked), max(linked, default=0)))
        if triggers or len(priority) != len(findings):
            raise ValueError("unmatched finding")
    return windows, rules, len(findings)


def evaluate(rows, names):
    values = measure(rows)
    ranks = {rank: i for i, rank in enumerate(sorted({r.rank for r in rows}))}
    check = average_precision_score([r.grade >= 2 for r in rows], [ranks[r.rank] for r in rows])
    if not np.isclose(check, values["ap"]):
        raise ValueError("AP mismatch")
    for field, positive in [("misses", True), ("false_alerts", False)]:
        values[field] = dict(
            Counter(
                name
                for name, r in zip(names, rows, strict=True)
                if (r.grade >= 2) == positive and r.alert != positive
            )
        )
    return values


def run(root, role, method, view):
    lock = json.loads(LOCK.read_text())
    if hashlib.sha256(MANIFEST.read_bytes()).hexdigest() != lock["manifest_sha256"]:
        raise ValueError("manifest drift")
    manifest = json.loads(MANIFEST.read_text())[role]
    windows, rules, count = prepare(root, role)
    cutoffs, scores, fit_time, infer_time = score(
        *(project(matrix(w), view) for w in windows), method
    )
    if role != "development":
        frozen = lock["cutoffs"][method][view]
        if not np.allclose(cutoffs, frozen, rtol=0, atol=1e-12):
            raise ValueError("unreproduced thresholds")
        cutoffs = frozen
    # The first label read occurs only after predictions and cutoff verification.
    labels = json.loads((root / f"{role}.labels").read_text())
    targets = windows[-1]
    matched = []
    for w in targets:
        (label,) = {tuple(labels[i - manifest["history"] - 1]) for i in w.ordinals}
        matched.append(label)
    if {t[0] for t in matched} != set(range(manifest["scenarios"])):
        raise ValueError("missing scenario")
    _, names, grades = zip(*matched, strict=True)
    baseline = [Decision(g, r, (r, p)) for g, (r, p) in zip(grades, rules, strict=True)]
    result = dict(
        role=role,
        method=method,
        view=view,
        windows=len(targets),
        findings=count,
        established=sum(bool(w.established) for w in targets),
        fit_ms=fit_time * 1000,
        infer_ms=infer_time * 1000,
        rules=evaluate(baseline, names),
        rss=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
        / (1048576 if sys.platform == "darwin" else 1024),
    )
    for level, cut in zip(LEVELS, cutoffs, strict=True):
        single = []
        hybrid = []
        for g, (rule, priority), s in zip(grades, rules, scores, strict=True):
            alert = bool(s > cut)
            single.append(Decision(g, alert, (float(s),)))
            hybrid.append(
                Decision(g, rule or alert, (rule or alert, rule and alert, priority, float(s)))
            )
        result[str(level)] = dict(
            cutoff=float(cut), single=evaluate(single, names), hybrid=evaluate(hybrid, names)
        )
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("role", choices=["development", "final", "adversarial"])
    parser.add_argument("method", choices=METHODS)
    parser.add_argument("view", choices=VIEWS)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as directory:
        print(
            json.dumps(
                run(Path(directory).resolve(), args.role, args.method, args.view), allow_nan=False
            )
        )
