"""Seeded Phase 6.1 cohorts. Only digests and generation parameters are committed."""

import hashlib
import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from random import Random

from logsentinel.evidence import new_file

# First Monday, seed, number of independent scenarios.
PLAN = {
    "training": ("2026-01-05", 6101, 800),
    "calibration": ("2026-02-02", 6211, 400),
    "development": ("2026-03-02", 6323, 360),
    "final": ("2026-04-06", 6427, 600),
    "adversarial": ("2026-05-04", 6551, 360),
}
MANIFEST = Path("benchmarks/ml_manifest.json")


def digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _scenario(rng: Random, role: str) -> str:
    if role == "adversarial":
        return rng.choice(
            (
                "rotation",
                "outage",
                "shared",
                "backup",
                "retry",
                "denials",
                "spread",
                "quiet",
                "slow",
                "spray",
                "missing",
                "recovery",
            )
        )
    if role not in ("training", "calibration") and rng.random() < 0.22:
        return rng.choice(("spread", "spray", "burst", "slow", "recovery", "quiet", "missing"))
    return rng.choices(
        ("office", "retry", "backup", "shared", "rotation", "outage", "denials"),
        (54, 25, 7, 6, 3, 2, 3),
    )[0]


def _sequence(kind: str, rng: Random) -> str:
    if kind in {"quiet", "backup", "office", "shared"}:
        return "+" * rng.randint(1, 9 if kind == "shared" else 3)
    if kind == "denials":
        return "?" * rng.randint(6, 28)
    if kind in {"rotation", "recovery", "retry"}:
        return "-" * rng.randint(1 if kind == "retry" else 3, 2 if kind == "retry" else 8) + "+"
    low, high = {
        "outage": (4, 12),
        "spray": (3, 11),
        "burst": (5, 13),
        "spread": (1, 4),
        "slow": (3, 5),
        "missing": (2, 5),
    }[kind]
    return "-" * rng.randint(low, high)


def generate(root: Path, role: str) -> dict:
    date, seed, count = PLAN[role]
    rng = Random(seed)
    base = datetime.fromisoformat(date).replace(tzinfo=UTC)
    path = root / f"{role}.jsonl"
    labels = root / f"{role}.labels"
    history = []
    cases = []
    tags = []
    for i in range(count):
        host = f"node-{seed}-{i}"
        user = f"user-{seed}-{i}"
        ip = f"2001:db8:{seed:x}:{i:x}::1"
        common = dict(host=host, user=user, source_ip=ip, action="login")
        # Earlier support is excluded from every estimator and every evaluation queue.
        if rng.random() < 0.5:
            for j in range(3):
                t = base + timedelta(hours=9, minutes=5 * j)
                history.append(dict(common, timestamp=t.isoformat(), outcome="success"))
        kind = _scenario(rng, role)
        grade = {
            "spread": 3,
            "spray": 3,
            "burst": 2,
            "slow": 2,
            "missing": 2,
            "recovery": 3,
            "quiet": 3,
            "outage": 1,
            "denials": 1,
        }.get(kind, 0)
        hour = 1 if kind == "backup" or rng.random() < 0.05 else 9
        start = base + timedelta(days=1 + i // 90, hours=hour, minutes=5 * (i % 90))
        clients = rng.randint(2, 5) if kind == "spread" else 1
        for client in range(clients):
            gap = rng.randint(46, 70) if kind == "slow" else rng.randint(1, 9)
            sequence = _sequence(kind, rng)
            for n, outcome in enumerate(sequence):
                event = common | dict(
                    timestamp=(start + timedelta(seconds=n * gap)).isoformat(),
                    outcome={"-": "failure", "+": "success", "?": "unknown"}[outcome],
                )
                if client:
                    event["source_ip"] = f"2001:db8:{seed:x}:{i:x}::{client + 1}"
                if kind in ("spray", "outage", "shared"):
                    event["user"] += f"-{n}"
                if kind == "missing":
                    event.update(host=None, user=None)
                if kind == "rotation":
                    event.update(action="ssh_publickey")
                if kind == "denials":
                    event.update(action="firewall_deny", user=None)
                copies = 2 if role == "adversarial" and n == 0 and rng.random() < 0.15 else 1
                for _ in range(copies):
                    cases.append(event)
                    if role not in ("training", "calibration"):
                        tags.append([i, kind, grade])
    with new_file(path) as stream:
        for row in history + cases:
            stream.write((json.dumps(row, sort_keys=True, separators=(",", ":")) + "\n").encode())
    with new_file(labels) as stream:
        stream.write(json.dumps(tags, separators=(",", ":")).encode())
    return dict(
        date=date,
        seed=seed,
        scenarios=count,
        history=len(history),
        events=len(cases),
        sha256=digest(path),
        labels_sha256=digest(labels),
    )
