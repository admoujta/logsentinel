"""Generate separated synthetic inputs without exporting scenario names or labels."""

import argparse
import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from random import Random

from logsentinel.evidence import new_file

# Each cohort uses disjoint IPs and identity namespaces. Grades live only in test fixtures.
COHORTS = {
    "training": (11, 1),
    "calibration": (22, 2),
    "development": (33, 3),
    "holdout": (44, 4),
    "adversarial": (55, 5),
}
PATTERNS = {
    "development": (
        "office",
        "retry",
        "backup",
        "spray",
        "recovery",
        "slow",
        "office",
        "unknown",
        "rotation",
        "burst",
        "shared",
        "spread",
        "denials",
        "night",
        "office",
        "service",
    ),
    "holdout": (
        "office",
        "drift",
        "unknown",
        "spread",
        "recovery",
        "night",
        "shared",
        "outage",
        "office",
        "burst",
        "backup",
        "service",
        "spray",
        "slow",
        "denials",
        "office",
        "retry",
        "quiet",
        "fanout",
        "office",
    ),
    "adversarial": (
        "rotation",
        "outage",
        "spray",
        "service",
        "quiet",
        "unknown",
        "shared",
        "maintenance",
        "drift",
        "night",
        "spread",
        "retry",
        "slow",
        "burst",
        "fanout",
        "recovery",
        "office",
        "denials",
        "backup",
        "duplicate",
    ),
}


def _activity(pattern: str, rng: Random) -> tuple[str, str]:
    """Return action and outcome sequence. A minus is a failure, plus a success."""
    if pattern == "normal":
        return "login", rng.choice(["+", "++", "-+", "+++", "-", "--+", "+-+", "++++"])
    sequences = {
        "office": "+",
        "retry": "-+",
        "backup": "+",
        "spray": "-" * 8,
        "recovery": "------+",
        "slow": "----",
        "unknown": "---",
        "rotation": "--------+",
        "burst": "-" * 9,
        "shared": "+" * 8,
        "spread": "---",
        "night": "++++",
        "service": "++++++",
        "denials": "-" * 24,
        "drift": "+" * 15,
        "outage": "-" * 12,
        "quiet": "+",
        "fanout": "-" * 4,
        "maintenance": "-----+",
        "duplicate": "---+",
    }
    action = {"rotation": "ssh_password", "denials": "firewall_deny"}.get(pattern, "login")
    return action, sequences[pattern]


def write(path: Path, split: str, *, contaminated: bool = False) -> dict[int, int]:
    """Return a physical ordinal to scenario index map for local evaluation only."""
    seed, month = COHORTS[split]
    rng = Random(seed)
    history = split in ("training", "calibration")
    patterns = ("normal",) * (320 if split == "training" else 80) if history else PATTERNS[split]
    origins = {}
    with new_file(path) as stream:
        for index, pattern in enumerate(patterns):
            if history:
                pattern = rng.choices(["normal", "shared", "unknown", "denials"], [90, 5, 4, 1])[0]
            day = index // 80 if history else 0
            hour = 9
            if pattern in ("night", "backup", "rotation", "maintenance", "service"):
                hour = 1
            # First Monday in each cohort month, with nonoverlapping five-minute buckets.
            monday = {1: 6, 2: 3, 3: 3, 4: 7, 5: 5}[month]
            base = datetime(2025, month, monday + day, hour, tzinfo=UTC) + timedelta(
                minutes=5 * (index % 80)
            )
            identity = index % 16 if history else index
            action, sequence = _activity(pattern, rng)
            if contaminated and index % 5 == 0:
                # Consume the ordinary sample's random draws before replacement.
                pattern = "spray"
                action, sequence = _activity(pattern, rng)
            for client in range(4 if pattern == "spread" else 1):
                addr = f"2001:db8:{seed:x}:{identity:x}::{client + 1}"
                gap = rng.randrange(2, 10)
                for n, sign in enumerate(sequence):
                    account = n if pattern in ("spray", "outage", "shared", "fanout") else 0
                    seconds = n * (65 if pattern == "slow" else gap)
                    row = dict(
                        timestamp=(base + timedelta(seconds=seconds)).isoformat(),
                        host=f"node-{seed}-{identity}",
                        user=f"acct-{seed}-{identity}-{account}",
                        source_ip=addr,
                        action=action,
                        outcome="success" if sign == "+" else "failure",
                    )
                    if pattern == "unknown":
                        row.update(user=None, host=None, source_ip=None)
                    if action == "firewall_deny":
                        row.update(user=None, outcome="unknown")
                    for _ in range(2 if pattern == "duplicate" and n == 1 else 1):
                        origins[len(origins) + 1] = index
                        stream.write((json.dumps(row, separators=(",", ":")) + "\n").encode())
    return origins


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    directory = parser.parse_args().directory
    for split in COHORTS:
        destination = directory / f"{split}.jsonl"
        print(split, len(write(destination, split)), "records")
