"""Recount rankings independently and isolate detector severity in a controlled run."""

import hashlib
import json
import math
import tomllib
from collections import Counter
from dataclasses import replace
from pathlib import Path

import pytest

from logsentinel.correlation import engine
from logsentinel.risk.config import RiskConfig
from logsentinel.risk.engine import assess

from .test_evaluation import metrics, scenario

FIXTURES = Path("tests/fixtures/risk")


def recount(ranked):
    """Count earlier lower grades with a histogram, and discount gains with natural logs."""
    grades = [grade for _, grade, _ in ranked]
    counts = Counter(grades)
    pairs = sum(counts[g] * counts[h] for g in counts for h in counts if g > h)
    earlier = Counter()
    inversions = 0
    for grade in grades:
        inversions += sum(earlier[g] for g in range(grade))
        earlier[grade] += 1
    gains = [0, 1, 3, 7]
    weights = [1 / math.log(i) for i in range(2, 7)]
    actual = sum(w * gains[g] for w, g in zip(weights, grades[:5], strict=True))
    best = sum(w * gains[g] for w, g in zip(weights, sorted(grades, reverse=True)[:5], strict=True))
    precision = 1 - (grades[:5].count(0) + grades[:5].count(1)) / 5
    result = (pairs - inversions, pairs, precision, actual / best)
    assert result == pytest.approx(metrics(grades, 5))
    print(ranked, result, "inversions", inversions)
    return result


@pytest.mark.parametrize(
    ("split", "expected"),
    [("development", (35, 51, 0.6, 0.62857036)), ("holdout", (45, 69, 0.8, 0.71966895))],
)
def test_original_recount(tmp_path, split, expected):
    cases = tomllib.loads((FIXTURES / f"{split}.toml").read_text())["cases"]
    path = tmp_path / "input.jsonl"
    labels = []
    with path.open("x") as stream:
        for index, (name, kind, count, hour, grade) in enumerate(cases, 1):
            for event in scenario(split, index, kind, count, hour):
                labels.append((name, grade))
                print(json.dumps(event), file=stream)
    ranked = []
    for item in assess([path]).assessments:
        (label,) = {labels[r.ordinal - 1] for r in item.references}
        ranked.append((*label, item.score))
    assert len(ranked) == len(cases)
    assert recount(ranked) == pytest.approx(expected)


def evidence(tmp_path):
    # Generate the queue without reading priorities. Each source has physical row labels.
    first, second = tmp_path / "first.jsonl", tmp_path / "second.jsonl"
    rows = {first: [], second: []}
    origins = {first: [], second: []}

    def add(
        name,
        count,
        hour,
        *,
        success=False,
        ssh=False,
        spray=False,
        duplicate=False,
        host="lab",
        other_operator=False,
    ):
        index = len(set(origins[first])) + 1
        for i in range(count + int(success)):
            path = second if i == count and other_operator else first
            user = f"person-{index}-{i}" if spray else f"account-{index}"
            event = dict(
                timestamp=f"2026-03-02T{hour:02}:10:{i:02}Z",
                action="ssh_password" if ssh else "login",
                user=user,
                source_ip=f"192.0.2.{index}",
                host=host,
                outcome="success" if i == count else "failure",
            )
            for _ in range(2 if duplicate and i == 1 else 1):
                rows[path].append(json.dumps(event))
                origins[path].append(name)

    add("approved_rotation", 9, 1, success=True, ssh=True)
    add("login_outage", 5, 10, spray=True)
    add("unauthorized_spray", 5, 11, spray=True)
    add("dormant_signin", 0, 3, success=True)
    add("service_maintenance", 6, 5, success=True)
    add("missing_asset", 5, 6, host=None)
    add("unrelated_operators", 5, 2, success=True, other_operator=True)
    add("duplicate_recovery", 4, 9, success=True, duplicate=True)
    add("urgent_unmatched", 5, 4, spray=True)
    add("approved_production_change", 7, 7, success=True, host="production")
    add("unknown_client", 5, 18, success=True)
    add("unexplained_burst", 5, 13)
    add("unconfirmed_recovery", 3, 15, success=True)
    add("ordinary_backup", 0, 22, success=True)
    for path, lines in rows.items():
        path.write_text("\n".join(lines) + "\n")
    return origins


@pytest.mark.parametrize("controlled", [False, True])
def test_adversarial_queue(tmp_path, monkeypatch, controlled):
    origins = evidence(tmp_path)
    paths = list(origins)
    original = engine.analyze

    def controlled_analysis(path, **kwargs):
        result = original(path, **kwargs)
        # A single critical-severity lead is simulated only in the controlled run.
        findings = tuple(
            f.model_copy(update={"severity": "critical"})
            if origins[path][f.record_references[-1] - 1] == "urgent_unmatched"
            else f
            for f in result.findings
        )
        return replace(result, findings=findings)

    if controlled:
        monkeypatch.setattr(engine, "analyze", controlled_analysis)
    case = assess(reversed(paths))
    assert case.assessments == assess([*paths, paths[0]]).assessments
    labels = tomllib.loads((FIXTURES / "adversarial.toml").read_text())["priority"]
    names = {hashlib.sha256(p.read_bytes()).hexdigest(): names for p, names in origins.items()}
    ranked = []
    subjects = {}
    for item in case.assessments:
        (name,) = {names[r.sha256][r.ordinal - 1] for r in item.references}
        subjects[name] = item.subject_id
        ranked.append((name, labels[name], item.score))
        assert item.score == sum(f.points for _, f in item.factors)
        if name == "urgent_unmatched":
            assert item.subject_type == "finding" and item.score == (52 if controlled else 42)
        if name == "unrelated_operators":
            assert item.subject_type == "incident" and len(item.evidence_digests) == 2
        if name == "duplicate_recovery":
            assert item.factors.frequency.points == 10
    assert sorted(name for name, _, _ in ranked) == sorted(labels)
    assert len({i for item in case.assessments for i in item.finding_ids}) == case.total_findings
    print("controlled", controlled, case.events, case.total_findings, case.incident_count)
    assert recount(ranked) == pytest.approx((27 if controlled else 26, 67, 0.4, 0.21869566))
    # Explicit asset context can conflict with approved maintenance.
    scoped = assess(paths, config=RiskConfig(critical_assets=["production"]))
    change = next(
        a for a in scoped.assessments if a.subject_id == subjects["approved_production_change"]
    )
    assert change.score == 81 and change.classification == "CRITICAL"
