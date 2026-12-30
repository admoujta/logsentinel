"""Fixed scenario evaluation, separate from threshold unit tests and CLI generation."""

import json
from collections import Counter
from datetime import UTC, datetime, timedelta
from pathlib import Path

from logsentinel.detection.engine import analyze


def observation(
    second,
    action="login",
    outcome="failure",
    *,
    user="fixture-1",
    host="fixture-host",
    ip="198.51.100.10",
):
    start = datetime(2026, 3, 2, 11, 0, tzinfo=UTC)
    return dict(
        timestamp=(start + timedelta(seconds=second)).isoformat(),
        action=action,
        outcome=outcome,
        user=user,
        host=host,
        source_ip=ip,
    )


def cases():
    return {
        "01": [observation(100, outcome="success")],
        "02": [observation(t) for t in (13, 2, 8, 6, 4, 19, 25)],
        "03": [observation(i * 29, user=f"fixture-{i}") for i in range(8)],
        "04": [observation(t) for t in (2, 14, 40, 80)] + [observation(141, outcome="success")],
        "05": [observation(13 * 3600, outcome="success")],
        "06": [observation(4 * i, "ssh_publickey", ip="2001:db8::a") for i in range(9)],
        "07": [observation(i, "firewall_deny", "unknown", user=None) for i in range(31)],
        "08": [observation(1), observation(14), observation(30, outcome="success")],
        "09": [observation(5 * 86400, outcome="success")],
        "10": [observation(7 * i) for i in range(6)],
        "11": [observation(i * 99, user=f"fixture-{i}") for i in range(8)],
        "12": [observation(t, host=None) for t in (0, 10, 30, 90)]
        + [observation(110, outcome="success", host=None)],
        "13": [
            observation(i, "firewall_deny", "unknown", ip=f"192.0.2.{1 + i % 4}") for i in range(40)
        ],
        "14": [observation(i) for i in range(4)]
        + [observation(10, outcome="success", host="other")],
        "15": [observation(12)] * 10,
        "16": [observation(i * 3, "ssh_password") for i in range(7)]
        + [observation(30, "ssh_password", "success")],
    }


def test_scenario_rule_matrix(tmp_path):
    labels = json.loads((Path(__file__).parent / "fixtures/detection/labels.json").read_text())
    inputs = cases()
    assert inputs.keys() == labels.keys()
    matrix = Counter()
    errors = []
    for key, events in inputs.items():
        path = tmp_path / f"{key}.jsonl"
        path.write_text("".join(json.dumps(e) + "\n" for e in events))
        result = analyze(path)
        assert result.accepted == len(events) and result.rejected == 0
        predicted = {finding.rule_id for finding in result.findings}
        expected = set(labels[key]["leads"])
        assert expected | predicted <= set(result.enabled_rules)
        for rule in result.enabled_rules:
            actual = rule in predicted
            correct = actual == (rule in expected)
            cell = ("T" if correct else "F") + ("P" if actual else "N")
            matrix[cell] += 1
            if not correct:
                errors.append((key, rule, cell))
    tp, fp, fn = matrix["TP"], matrix["FP"], matrix["FN"]
    print(dict(matrix), errors)
    print("precision", tp / (tp + fp), "recall", tp / (tp + fn), "F1", 2 * tp / (2 * tp + fp + fn))
    assert sum(matrix.values()) == 96
    # Freeze the reviewed baseline, including misses. Reassess changes against the labels.
    assert matrix == {"TP": 8, "TN": 84, "FP": 2, "FN": 2}
    assert errors == [
        ("09", "LS-004", "FP"),
        ("10", "LS-001", "FP"),
        ("11", "LS-002", "FN"),
        ("12", "LS-003", "FN"),
    ]
