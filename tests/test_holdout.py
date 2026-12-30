"""Frozen review scenarios. Inputs are constructed without rule settings or labels."""

import json
import runpy
import tomllib
from datetime import UTC, datetime, timedelta
from pathlib import Path

from logsentinel.detection.engine import analyze

RULES = tuple(f"LS-{n:03d}" for n in range(1, 7))


def event(
    t, action="login", outcome="failure", *, host="node-a", user="operator", ip="2001:db8:10::1"
):
    start = datetime(2026, 4, 8, 14, tzinfo=UTC)
    return dict(
        timestamp=(start + timedelta(seconds=t)).isoformat(),
        action=action,
        outcome=outcome,
        host=host,
        user=user,
        source_ip=ip,
    )


def holdout():
    return {
        "H01": [event(t) for t in (61, 2, 4, 58, 13, 26)],
        "H02": [event(37) for _ in range(7)],
        "H03": [event(21 * i, user=f"staff-{i}", host=f"app-{i % 2}") for i in range(7)],
        "H04": [event(i, user=f"staff-{i}", ip=f"192.0.2.{i + 1}") for i in range(12)],
        "H05": [event(i * 35, "ssh_publickey") for i in range(4)] + [event(130, outcome="success")],
        "H06": [event(i, ip=None) for i in range(4)] + [event(40, outcome="success", ip=None)],
        "H07": [event(0, outcome="success") | {"timestamp": "2026-04-08T09:45:00+04:00"}],
        "H08": [event(4 * 86400, "ssh_publickey", "success")],
        "H09": [event(i * 2, ("ssh_password", "ssh_publickey")[i % 2]) for i in range(8)],
        "H10": [event(32 * i, "ssh_password") for i in range(9)],
        "H11": [event(2 * i, "firewall_deny", "unknown", host=f"fw-{i % 2}") for i in range(25)],
        "H12": [event(i, "firewall_deny", "unknown", ip=None) for i in range(30)],
        "H13": [event(2)] * 12,
        "H14": [event(i * 4, user="service") for i in range(8)],
        "H15": [event(i, user=f"office-{i}") for i in range(9)],
        "H16": [event(i, user=f"team-{i}", ip=f"198.51.100.{i + 1}") for i in range(17)],
        "H17": [event(t) for t in (11, 19, 23)] + [event(28, outcome="success", user="second")],
        "H18": [event(t) for t in (3, 45, 62)] + [event(70, outcome="success")],
        "H19": [event(-6 * 3600, outcome="success")],
        "H20": [event(9 * 3600, outcome="success")],
        "H21": [event(i, "ssh_publickey") for i in range(11)],
        "H22": [event(i, "ssh_publickey", host=f"edge-{i}") for i in range(9)],
        "H23": [event(i, "firewall_allow", "unknown") for i in range(44)],
        "H24": [event(i, "firewall_deny", "unknown") for i in range(23)],
    }


def metrics(counts):
    tp, fp, fn, _ = counts
    return tuple(
        n / d if d else None for n, d in [(tp, tp + fp), (tp, tp + fn), (2 * tp, 2 * tp + fp + fn)]
    )


def scores(inputs, expected, tmp_path):
    predicted = {rule: set() for rule in RULES}
    for key, events in inputs.items():
        path = tmp_path / f"{key}.jsonl"
        path.write_text("".join(json.dumps(row) + "\n" for row in events))
        result = analyze(path)
        assert (
            result.enabled_rules == RULES and result.accepted == len(events) and not result.rejected
        )
        for finding in result.findings:
            predicted[finding.rule_id].add(key)
    totals = [0] * 4
    for rule in RULES:
        truth = {key for key in inputs if rule in expected[key]}
        alerts = predicted[rule]
        counts = (
            len(truth & alerts),
            len(alerts - truth),
            len(truth - alerts),
            len(inputs.keys() - (truth | alerts)),
        )
        assert sum(counts) == len(inputs)
        totals = [a + b for a, b in zip(totals, counts, strict=True)]
        print(
            rule,
            counts,
            metrics(counts),
            "FP",
            sorted(alerts - truth),
            "FN",
            sorted(truth - alerts),
        )
    print("pooled", totals, metrics(totals))
    return totals


def test_holdout(tmp_path):
    labels = tomllib.loads((Path(__file__).parent / "fixtures/detection/holdout.toml").read_text())
    inputs = holdout()
    positive, benign = labels["positive"], labels["benign"]
    assert not positive.keys() & benign.keys()
    assert inputs.keys() == positive.keys() | benign.keys()
    assert len(positive) == len(benign) == 12
    assert all(list(positive.values()).count(rule) == 2 for rule in RULES)
    expected = {k: {positive[k]} if k in positive else set() for k in inputs}
    totals = scores(inputs, expected, tmp_path)
    assert totals == [7, 6, 5, 126]


def test_independent_baseline_recount(tmp_path):
    # Review intent separately, then compare the reviewed labels with the original file.
    reviewed = {
        "02": [1],
        "03": [2],
        "04": [3],
        "05": [4],
        "06": [5],
        "07": [6],
        "11": [2],
        "12": [3],
        "16": [3, 5],
    }
    base = Path(__file__).parent
    inputs = runpy.run_path(str(base / "test_evaluation.py"))["cases"]()
    truth = {key: {f"LS-{n:03d}" for n in reviewed.get(key, [])} for key in inputs}
    labels = json.loads((base / "fixtures/detection/labels.json").read_text())
    assert truth == {key: set(row["leads"]) for key, row in labels.items()}
    assert scores(inputs, truth, tmp_path) == [8, 2, 2, 84]
