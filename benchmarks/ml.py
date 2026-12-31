"""Benchmark the full installed ML command. Run from the repository root."""

import argparse
import json
import os
import re
import statistics
import subprocess
import sys
import tempfile
from pathlib import Path
from time import perf_counter

from analysis import digest
from correlation import entities
from ml_data import write

from logsentinel.synthetic import generate


def trial(args: list[str], paths: list[Path], originals: list[str]):
    if originals != [digest(p) for p in paths]:
        raise RuntimeError("changed source before trial")
    with tempfile.TemporaryFile() as out:
        start = perf_counter()
        pid = os.posix_spawnp(
            args[0],
            args,
            os.environ,
            file_actions=[(os.POSIX_SPAWN_DUP2, out.fileno(), 1)],
        )
        _, status, usage = os.wait4(pid, 0)
        elapsed = perf_counter() - start
        out.seek(0)
        summary = out.read().decode()
    if os.waitstatus_to_exitcode(status) or "\nComplete  |" not in summary:
        raise RuntimeError("incomplete run")
    if originals != [digest(p) for p in paths]:
        raise RuntimeError("changed source")
    times = re.search(
        r"Stage seconds  features ([\d.]+)  training ([\d.]+)  inference ([\d.]+)", summary
    )
    counts = re.search(
        r"Fit (\d+)  Calibration (\d+)  Scored (\d+)\nRule findings (\d+).*\nAnomalies (\d+)",
        summary,
    )
    if not times or not counts:
        raise RuntimeError("missing stage totals")
    peak = usage.ru_maxrss / (1024**2 if sys.platform == "darwin" else 1024)
    return (elapsed, *map(float, times.groups())), peak, tuple(map(int, counts.groups()))


def benchmark(train: Path, calibration: Path, case: list[Path], events: int, svm: bool):
    paths = [train, calibration, *case]
    originals = [digest(p) for p in paths]
    args = [
        "logsentinel",
        "ml",
        "analyze",
        "--train-input",
        str(train),
        "--calibration-input",
        str(calibration),
    ]
    if svm:
        args.extend(["--config", "configs/ml-svm.toml"])
    for path in case:
        args.extend(["--input", str(path)])
    trials = [trial(args, paths, originals) for _ in range(3)]
    times, peaks, counts = zip(*trials, strict=True)
    if len(set(counts)) != 1:
        raise RuntimeError("inconsistent predictions")
    # Independently recount the machine-readable export outside timed regions.
    with tempfile.TemporaryFile() as stream:
        subprocess.run([*args, "--json"], stdout=stream, check=True)
        stream.seek(0)
        data = json.load(stream)
    card = data["model"]
    digests = [
        s["sha256"] for s in (*card["training"], *card["calibration"], *data["investigation"])
    ]
    verified = (
        card["fit_windows"],
        card["calibration_windows"],
        len(data["windows"]),
        len(data["findings"]),
        sum(w["anomaly_id"] is not None for w in data["windows"]),
    )
    if (
        data["complete"] is not True
        or sorted(originals) != sorted(digests)
        or originals != [digest(p) for p in paths]
        or verified != counts[0]
        or sum(s["records"] for s in data["investigation"]) != events
    ):
        raise RuntimeError("export verification failed")
    medians = [statistics.median(t) for t in zip(*times, strict=True)]
    print(events, "SHA-256", originals)
    print("trial seconds", times, "peak MiB", peaks)
    print(
        "median full/features/fit/infer",
        medians,
        "per second",
        events / medians[0],
        "fit/cal/score/rules/anomalies",
        counts[0],
        flush=True,
    )


def run(root: Path, svm: bool = False):
    train, calibration = root / "train.jsonl", root / "calibration.jsonl"
    write(train, "training")
    write(calibration, "calibration")
    for n in (10000, 100000):
        path = root / f"{n}.jsonl"
        generate(path, n, 42)
        benchmark(train, calibration, [path], n, svm)
    a, b, many = (root / f"{name}.jsonl" for name in ("failed", "success", "many"))
    entities(a, 2000, failures=True)
    entities(b, 2000)
    benchmark(train, calibration, [a, b], 12000, svm)
    entities(many, 10000)
    benchmark(train, calibration, [many], 10000, svm)


if __name__ == "__main__":
    if sys.platform not in ("darwin", "linux"):
        raise SystemExit("RSS conversion requires macOS or Linux")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--svm", action="store_true")
    options = parser.parse_args()
    with tempfile.TemporaryDirectory() as directory:
        run(Path(directory).resolve(), options.svm)
