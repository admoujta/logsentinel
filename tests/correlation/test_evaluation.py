"""Micro-averaged, case-local evaluation of unordered finding pairs."""

import hashlib
import json
import tomllib
from collections import Counter
from itertools import combinations
from pathlib import Path

import pytest

from logsentinel.correlation.config import CorrelationConfig
from logsentinel.correlation.engine import correlate
from logsentinel.correlation.strategies import _group

from .fixtures import finding
from .scenarios import development, holdout


def pairs(groups):
    return {frozenset(pair) for group in groups for pair in combinations(group, 2)}


def errors(groups, reference):
    # Absent members are separate singletons, including undetected leads.
    owner = {m: group for group in reference for m in group}
    return sum(len({owner.get(m, m) for m in g}) > 1 for g in groups)


def score(truth, predicted, singles):
    actual, expected = pairs(predicted), pairs(truth)
    return Counter(
        tp=len(actual & expected),
        fp=len(actual - expected),
        fn=len(expected - actual),
        merges=errors(predicted, truth),
        splits=errors(truth, predicted),
        exact=len(truth & predicted),
        target=len(truth),
        incidents=len(predicted),
        uncorrelated=len(singles),
        leads=len(singles) + sum(map(len, predicted)),
    )


def metrics(counts):
    tp, fp, fn = (counts[k] for k in ("tp", "fp", "fn"))
    return tuple(
        n / d if d else None for n, d in [(tp, tp + fp), (tp, tp + fn), (2 * tp, 2 * tp + fp + fn)]
    )


def test_metrics():
    truth = {frozenset("abc"), frozenset("de")}
    predicted = {frozenset("abd"), frozenset("ef")}
    counts = score(truth, predicted, ["c"])
    assert counts == dict(
        tp=1,
        fp=3,
        fn=3,
        merges=2,
        splits=2,
        exact=0,
        target=2,
        incidents=2,
        uncorrelated=1,
        leads=6,
    )
    assert metrics(counts) == (0.25, 0.25, 0.25)
    assert metrics(Counter()) == (None, None, None)
    assert metrics(Counter(tp=2, fp=1, fn=3)) == pytest.approx((2 / 3, 2 / 5, 0.5))


def prepare(directory, files):
    paths, controlled, names = [], [], {}
    for letter, (rows, specs) in zip("abc", files, strict=False):
        path = directory / f"{letter}.jsonl"
        path.write_text("".join(json.dumps(row) + "\n" for row in rows))
        paths.append(path)
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        for spec in specs.split():
            number, positions = spec.split(":")
            refs = list(map(int, positions.split(",")))
            row = rows[refs[-1] - 1]
            member = finding(
                f"LS-00{number}",
                first_observed=rows[refs[0] - 1]["timestamp"],
                last_observed=row["timestamp"],
                evidence_sha256=digest,
                source_ips=[row["source_ip"]] if row["source_ip"] else [],
                usernames=[row["user"]],
                hosts=[row["host"]],
                record_references=refs,
                observed_count=len(refs),
            )
            names.setdefault(member.finding_id, f"{letter}{number}.{refs[-1]}")
            controlled.append(member)
    assert len(paths) == len(files)
    return paths, controlled, names


@pytest.mark.parametrize("suite", [development, holdout])
@pytest.mark.parametrize("mode", ["controlled", "pipeline"])
def test_membership(tmp_path, suite, mode):
    labels = Path(__file__).parents[1] / "fixtures" / "correlation" / f"{suite.__name__}.toml"
    truth = tomllib.loads(labels.read_text())
    cases = suite()
    assert truth.keys() == cases.keys()
    total = Counter()
    for key, files in cases.items():
        directory = tmp_path / key
        directory.mkdir()
        paths, controlled, names = prepare(directory, files)
        expected = {frozenset(g) for g in truth[key]}
        assert all(len(g) >= 2 and g <= set(names.values()) for g in expected)
        assert sum(map(len, expected)) == len(set().union(*expected))
        result = (
            _group(controlled, CorrelationConfig()) if mode == "controlled" else correlate(paths)
        )
        found = {frozenset(names[i] for i in item.finding_ids) for item in result.incidents}
        singletons = {names[i] for i in result.uncorrelated_ids}
        counts = score(expected, found, singletons)
        assert counts["leads"] == len(set.union(singletons, *found))
        if counts["fp"] or counts["fn"]:
            print(
                key,
                "extra",
                pairs(found) - pairs(expected),
                "missed",
                pairs(expected) - pairs(found),
            )
        total.update(counts)
    print(suite.__name__, mode, dict(total), metrics(total))
    # Pin the observed error counts, including the missing coarse-clock trigger.
    baseline = (10, 0, 1, 0, 1, 6, 7, 6, 263, 277)
    if suite is holdout:
        baseline = (
            (8, 2, 4, 2, 4, 4, 8, 6, 9, 23)
            if mode == "controlled"
            else (6, 2, 6, 2, 5, 3, 8, 6, 9, 22)
        )
    fields = [
        "tp",
        "fp",
        "fn",
        "merges",
        "splits",
        "exact",
        "target",
        "incidents",
        "uncorrelated",
        "leads",
    ]
    assert dict(total) == dict(zip(fields, baseline, strict=True))
