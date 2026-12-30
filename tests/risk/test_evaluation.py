"""Independent analyst intent, synthetic evidence and ranking arithmetic."""

import json
import math
import tomllib
from itertools import combinations
from pathlib import Path

import pytest

from logsentinel.risk.engine import assess


def metrics(grades: list[int], k: int):
    """Use delivered order, ignoring pairs of equal analyst priority."""
    if not 1 <= k <= len(grades):
        raise ValueError("invalid cutoff")
    pairs = [(a, b) for a, b in combinations(grades, 2) if a != b]
    correct = sum(a > b for a, b in pairs)
    precision = sum(g >= 2 for g in grades[:k]) / k

    def dcg(order):
        return sum((2**g - 1) / math.log2(i + 2) for i, g in enumerate(order[:k]))

    ideal = dcg(sorted(grades, reverse=True))
    return correct, len(pairs), precision, dcg(grades) / ideal if ideal else None


def test_metric_arithmetic():
    assert metrics([3, 2, 1, 0], 2) == (6, 6, 1, 1)
    assert metrics([0, 0], 1) == (0, 0, 0, None)
    assert metrics([0, 1, 2, 3], 2) == (0, 6, 0, pytest.approx(1 / (7 * math.log2(3) + 3)))
    assert metrics([1, 3, 1], 2) == (
        1,
        2,
        0.5,
        pytest.approx((math.log2(3) + 7) / (7 * math.log2(3) + 1)),
    )
    with pytest.raises(ValueError):
        metrics([1], 2)


def scenario(split, index, kind, failures, hour):
    day = "2026-01-05" if split == "development" else "2026-02-10"
    if kind == "weekend":
        day = "2026-02-14"
    for i in range(
        failures + int(kind in {"success", "recovery", "shared", "duplicate", "ssh", "weekend"})
    ):
        user = f"{split}-{index}"
        if kind == "spray":
            user += f"-{i}"
        if kind == "shared":
            user = f"service-{split}"
        row = dict(
            user=user,
            host=None if kind == "missing" else f"lab-{index}",
            source_ip=f"192.0.2.{index}",
            timestamp=f"{day}T{hour:02}:00:{i:02}Z",
            action="ssh_password" if kind == "ssh" else "login",
            outcome="success" if i == failures else "failure",
        )
        if kind == "denials":
            row.update(action="firewall_deny", outcome="unknown", user=None)
        yield row
        if kind == "duplicate" and i == 1:
            yield row


@pytest.mark.parametrize("split", ["development", "holdout"])
def test_ranked_queue(tmp_path, split):
    fixture = Path("tests/fixtures/risk") / f"{split}.toml"
    cases = tomllib.loads(fixture.read_text())["cases"]
    path = tmp_path / "queue.jsonl"
    labels = {}
    origins = {}
    with path.open("x") as stream:
        for index, (name, kind, failures, hour, grade) in enumerate(cases, 1):
            assert name not in labels and grade in range(4)
            labels[name] = grade
            for row in scenario(split, index, kind, failures, hour):
                origins[len(origins) + 1] = name
                print(json.dumps(row), file=stream)
    case = assess([path, path])
    assert case.assessments == assess([path]).assessments
    assert case.repeated_imports == 1 and case.events == len(origins)
    ranked = []
    for item in case.assessments:
        (name,) = {origins[r.ordinal] for r in item.references}
        ranked.append((name, labels[name], item.score))
    assert sorted(name for name, _, _ in ranked) == sorted(labels)
    grades = [grade for _, grade, _ in ranked]
    correct, pairs, precision, ndcg = metrics(grades, 5)
    wrong = [(a[0], b[0]) for a, b in combinations(ranked, 2) if a[1] < b[1]]
    tied = [(a[0], b[0]) for a, b in combinations(ranked, 2) if a[1] != b[1] and a[2] == b[2]]
    print(split, case.events, case.total_findings, ranked)
    print(correct, pairs, correct / pairs, precision, ndcg, "inversions", wrong, "ties", tied)
    assert correct + len(wrong) == pairs
    # Pin the published measurements, never feed the labels into assessment.
    expected = {
        "development": (35, 51, 0.6, 0.62857036),
        "holdout": (45, 69, 0.8, 0.71966895),
    }
    assert (correct, pairs, precision, ndcg) == pytest.approx(expected[split])


def test_cardinality(tmp_path):
    path = tmp_path / "identities.jsonl"
    with path.open("x") as stream:
        for i in range(512):
            row = next(scenario("development", 1, "success", 0, 3))
            row.update(user=f"lab-{i}", source_ip=f"2001:db8::{i:x}")
            print(json.dumps(row), file=stream)
    case = assess([path])
    assert case.uncorrelated_findings == len(case.assessments) == 512
    assert len({item.assessment_id for item in case.assessments}) == 512
