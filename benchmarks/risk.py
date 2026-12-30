"""Measure the installed risk CLI using Phase 4 workloads on macOS or Linux."""

import argparse
import json
import os
import re
import statistics
import subprocess
import sys
import tempfile
from collections import Counter
from pathlib import Path
from time import perf_counter

from analysis import digest
from correlation import entities
from correlation import trial as correlate_trial

from logsentinel.synthetic import generate

BANDS = ("LOW", "MEDIUM", "HIGH", "CRITICAL")


def trial(args: list[str], paths: list[Path], originals: list[str], events: int):
    with tempfile.TemporaryFile() as output:
        start = perf_counter()
        pid = os.posix_spawnp(
            "logsentinel",
            args,
            os.environ,
            file_actions=[(os.POSIX_SPAWN_DUP2, output.fileno(), 1)],
        )
        _, status, usage = os.wait4(pid, 0)
        elapsed = perf_counter() - start
        output.seek(0)
        summary = output.read().decode()
    if os.waitstatus_to_exitcode(status) or "\nComplete  |" not in summary:
        raise RuntimeError("incomplete risk run")
    if originals != [digest(p) for p in paths]:
        raise RuntimeError("changed evidence")
    match = re.search(
        r"^Assessments (\d+)  LOW (\d+)  MEDIUM (\d+)  HIGH (\d+)  CRITICAL (\d+)$",
        summary,
        re.M,
    )
    if (
        not match
        or f"Events {events}  " not in summary
        or f"Verified evidence {len(paths)}  " not in summary
    ):
        raise RuntimeError("unexpected summary")
    divisor = 1024**2 if sys.platform == "darwin" else 1024
    return elapsed, usage.ru_maxrss / divisor, tuple(map(int, match.groups()))


def report(events: int, trials: list):
    times, peaks, counts = zip(*trials, strict=True)
    if len(set(counts)) != 1:
        raise RuntimeError("inconsistent results")
    median = statistics.median(times)
    print(
        f"{events} events, {median:.6f}s median, {events / median:,.0f}/s, "
        f"{max(peaks):.2f} MiB peak, counts {counts[0]}"
    )
    print(f"Seconds {times}, MiB {peaks}", flush=True)


def control(paths: list[Path], events: int):
    """Run with the Phase 4 environment active for a comparison across commits."""
    originals = [digest(p) for p in paths]
    trials = []
    for _ in range(3):
        seconds, peak, totals = correlate_trial(paths, originals, events)
        # The Phase 4 helper divides raw wait4 RSS by 1024 on both platforms.
        trials.append((seconds, peak / 1024 if sys.platform == "darwin" else peak, totals))
    print("Verified correlate SHA-256", originals)
    report(events, trials)


def benchmark(paths: list[Path], events: int):
    originals = [digest(p) for p in paths]
    args = ["logsentinel", "risk"]
    for path in paths:
        args.extend(["--input", str(path)])
    trials = [trial(args, paths, originals, events) for _ in range(3)]
    # An untimed full export independently checks digests omitted from human output.
    with tempfile.TemporaryFile() as stream:
        subprocess.run([*args, "--json"], stdout=stream, check=True)
        stream.seek(0)
        data = json.load(stream)
    counts = Counter(a["classification"] for a in data["assessments"])
    if (
        data["complete"] is not True
        or sorted(originals) != data["evidence_digests"]
        or originals != [digest(p) for p in paths]
        or data["events"] != events
        or data["total_assessments"] != counts.total()
        or (counts.total(), *(counts[k] for k in BANDS)) != trials[0][2]
        or data["risk_distribution"] != {k: counts[k] for k in BANDS}
    ):
        raise RuntimeError("JSON verification failed")
    print("Verified SHA-256", originals)
    report(events, trials)
    if events == 100000:
        print("Same-host correlate control")
        control(paths, events)


def run(root: Path, *, correlation_only: bool = False):
    measure = control if correlation_only else benchmark
    for count in (10000, 100000):
        path = root / f"{count}.jsonl"
        generate(path, count, 42)
        measure([path], count)
    a, b, many = (root / f"{name}.jsonl" for name in ("failed", "success", "many"))
    entities(a, 2000, failures=True)
    entities(b, 2000)
    measure([a, b], 12000)
    entities(many, 10000)
    measure([many], 10000)


if __name__ == "__main__":
    if sys.platform not in ("darwin", "linux"):
        raise SystemExit("RSS conversion requires macOS or Linux")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--correlation-only", action="store_true", help="Run Phase 4 controls.")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as directory:
        run(Path(directory).resolve(), correlation_only=args.correlation_only)
