"""Independent contingency-table recount for the original and new evaluations."""

import tomllib
from collections import Counter
from math import comb
from pathlib import Path

import pytest

from logsentinel.correlation.config import CorrelationConfig
from logsentinel.correlation.engine import correlate
from logsentinel.correlation.strategies import _group

from .scenarios import BURST, RECOVERY, burst, development, holdout, row, success
from .test_evaluation import metrics, prepare, score


def adversarial():
    shared = dict(user="svc-lab", host="gateway")
    ssh = [row(i, action="ssh_publickey", **shared) for i in range(5)]
    ssh.append(row(12, "success", action="ssh_publickey", **shared))
    attempts, _ = burst(7)
    same_tick = [row(i) for i in (2, 3, 4, 4, 5)] + [row(9, "success")]
    return {
        "shared_service": [burst(20, **shared), success(35, **shared)],
        "maintenance": [(ssh, "5:1,2,3,4,5 " + RECOVERY)],
        "competing": [burst(40, **shared), burst(47, **shared), success(52, **shared)],
        "skew": [burst(50), success(49)],
        "missing_address": [burst(5, **shared), success(17, source_ip=None, **shared)],
        "overlapping_exports": [burst(7), (attempts + [row(20, user="other")], BURST), success(12)],
        "copied_file": [burst(7), burst(7), success(12)],
        "duplicate_tick": [(same_tick, BURST + " " + RECOVERY)],
        "retransmission": [(same_tick, "3:1,2,3,5,6 4:6")],
        "ambiguous_success": [burst(10), success(17), success(40)],
        "tenant_gateway": [burst(user="east/worker"), success(user="west/worker")],
        "parallel": [
            burst(user="first"),
            burst(user="second"),
            ([row(15, "success", user=u) for u in ("first", "second")], "4:1 4:2"),
        ],
    }


def independent_counts(truth, predicted):
    # For a pair to be correct it must occupy the same row and column.
    cells = [[len(t & p) for p in predicted] for t in truth]
    tp = sum(comb(n, 2) for line in cells for n in line)
    expected, actual = (sum(comb(len(g), 2) for g in groups) for groups in (truth, predicted))
    merges = sum(not any(p <= t for t in truth) for p in predicted)
    splits = sum(not any(t <= p for p in predicted) for t in truth)
    exact = sum(any(p == t for p in predicted) for t in truth)
    return tp, actual - tp, expected - tp, merges, splits, exact


@pytest.mark.parametrize("suite", [development, holdout, adversarial])
@pytest.mark.parametrize("mode", ["controlled", "pipeline"])
def test_independent_recount(tmp_path, suite, mode):
    base = Path(__file__).parents[1] / "fixtures" / "correlation"
    labels = tomllib.loads((base / f"{suite.__name__}.toml").read_text())
    cases = suite()
    assert cases.keys() == labels.keys()
    totals = Counter()
    for key, files in cases.items():
        directory = tmp_path / key
        directory.mkdir()
        paths, controlled, names = prepare(directory, files)
        targets = [frozenset(g) for g in labels[key]]
        assert all(len(t) >= 2 and t <= set(names.values()) for t in targets)
        assert sum(map(len, targets)) == len(set().union(*targets))
        result = (
            _group(reversed(controlled), CorrelationConfig())
            if mode == "controlled"
            else correlate(reversed(paths))
        )
        predicted = [
            frozenset(names[m] for m in incident.finding_ids) for incident in result.incidents
        ]
        ids = [*result.uncorrelated_ids, *(m for i in result.incidents for m in i.finding_ids)]
        assert len(ids) == len(set(ids))
        missing = {names[i] for i in names.keys() - set(ids)}
        assert missing == (
            {"a1.5"} if mode == "pipeline" and key in {"duplicate_tick", "coarse_clock"} else set()
        )
        counts = score(set(targets), set(predicted), result.uncorrelated_ids)
        assert independent_counts(targets, predicted) == (
            counts["tp"],
            counts["fp"],
            counts["fn"],
            counts["merges"],
            counts["splits"],
            counts["exact"],
        )
        if counts["merges"] or counts["splits"]:
            print(key, counts["merges"], counts["splits"])
        totals.update(counts)
    tp, fp, fn = totals["tp"], totals["fp"], totals["fn"]
    precision, recall = tp / (tp + fp), tp / (tp + fn)
    assert metrics(totals) == pytest.approx(
        (precision, recall, 2 * precision * recall / (precision + recall))
    )
    print(suite.__name__, mode, len(cases), dict(totals), metrics(totals))
    if suite is adversarial:
        expected = (11, 3, 6, 3, 5, 6, 31) if mode == "controlled" else (9, 3, 8, 3, 6, 5, 30)
        assert (
            tp,
            fp,
            fn,
            totals["merges"],
            totals["splits"],
            totals["exact"],
            totals["leads"],
        ) == expected
        assert totals["target"] == 11 and totals["uncorrelated"] == 9 and totals["incidents"] == 10
