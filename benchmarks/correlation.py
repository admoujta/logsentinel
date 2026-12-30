"""Linux benchmark for the installed CLI. Run with python benchmarks/correlation.py."""

import json
import os
import re
import statistics
import sys
import tempfile
from pathlib import Path
from time import perf_counter

from analysis import digest

from logsentinel.synthetic import generate


def entities(path: Path, count: int, *, failures: bool = False) -> None:
    with path.open("x") as stream:
        for i in range(1, count + 1):
            for second in range(5) if failures else (6,):
                row = dict(
                    timestamp=f"2026-01-05T01:00:0{second}Z",
                    user=f"user-{i}",
                    host="lab",
                    action="login",
                    source_ip=f"2001:db8::{i:x}",
                    outcome="failure" if failures else "success",
                )
                print(json.dumps(row), file=stream)


def trial(paths: list[Path], originals: list[str], events: int):
    args = ["logsentinel", "correlate"]
    for path in paths:
        args.extend(["--input", str(path)])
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
        raise RuntimeError("incomplete correlation")
    if originals != [digest(p) for p in paths] or sorted(originals) != re.findall(
        r"^Evidence SHA-256  (\w+)$", summary, re.M
    ):
        raise RuntimeError("evidence mismatch")
    match = re.search(
        r"^Events (\d+)  Findings (\d+)  Incidents (\d+)  "
        r"Uncorrelated (\d+)  Comparisons (\d+)$",
        summary,
        re.M,
    )
    if not match or int(match[1]) != events:
        raise RuntimeError("unexpected summary")
    return elapsed, usage.ru_maxrss / 1024, tuple(map(int, match.groups()[1:]))


def benchmark(paths: list[Path], events: int):
    originals = [digest(path) for path in paths]
    trials = [trial(paths, originals, events) for _ in range(3)]
    times, peaks, counts = zip(*trials, strict=True)
    if len(set(counts)) != 1:
        raise RuntimeError("inconsistent counts")
    median = statistics.median(times)
    print(
        f"{events} events, {median:.6f}s median, {events / median:,.0f}/s, "
        f"{max(peaks):.2f} MiB peak, findings/incidents/singletons/comparisons {counts[0]}"
    )
    print(f"Seconds {times}, MiB {peaks}, verified SHA-256 {originals}", flush=True)


def run(root: Path):
    for count in (10000, 100000):
        path = root / f"{count}.jsonl"
        generate(path, count, 42)
        benchmark([path], count)
    failures, successes, many = (root / f"{name}.jsonl" for name in ("failed", "success", "many"))
    entities(failures, 2000, failures=True)
    entities(successes, 2000)
    benchmark([failures, successes], 12000)
    entities(many, 10000)
    benchmark([many], 10000)


if __name__ == "__main__":
    if sys.platform != "linux":
        raise SystemExit("RSS calculation requires Linux")
    with tempfile.TemporaryDirectory() as directory:
        run(Path(directory))
