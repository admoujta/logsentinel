"""Measure the installed risk CLI using Phase 4 workloads on macOS or Linux."""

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
        # Phase 4 helper returns raw wait4 RSS divided by 1024 on all platforms.
        control = []
        for _ in range(3):
            seconds, peak, totals = correlate_trial(paths, originals, events)
            control.append((seconds, peak / 1024 if sys.platform == "darwin" else peak, totals))
        report(events, control)


def run(root: Path):
    for count in (10000, 100000):
        path = root / f"{count}.jsonl"
        generate(path, count, 42)
        benchmark([path], count)
    a, b, many = (root / f"{name}.jsonl" for name in ("failed", "success", "many"))
    entities(a, 2000, failures=True)
    entities(b, 2000)
    benchmark([a, b], 12000)
    entities(many, 10000)
    benchmark([many], 10000)


if __name__ == "__main__":
    if sys.platform not in ("darwin", "linux"):
        raise SystemExit("RSS conversion requires macOS or Linux")
    with tempfile.TemporaryDirectory() as directory:
        run(Path(directory).resolve())
