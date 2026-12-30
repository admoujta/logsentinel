"""Measure the installed Linux CLI on regenerated, temporary synthetic inputs."""

import hashlib
import os
import re
import statistics
import subprocess
import sys
import tempfile
from pathlib import Path
from time import perf_counter


def digest(path: Path) -> str:
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def trial(path: Path, count: int, expected: str) -> tuple[float, float, int]:
    with tempfile.TemporaryFile() as output:
        start = perf_counter()
        pid = os.posix_spawnp(
            "logsentinel",
            ["logsentinel", "analyze", "--input", str(path)],
            os.environ,
            file_actions=[(os.POSIX_SPAWN_DUP2, output.fileno(), 1)],
        )
        _, status, usage = os.wait4(pid, 0)
        elapsed = perf_counter() - start
        if os.waitstatus_to_exitcode(status):
            raise RuntimeError("analysis failed")
        output.seek(0)
        summary = output.read().decode()
    match = re.search(r"^Investigation leads  (\d+)", summary, re.MULTILINE)
    if not match or f"Accepted {count}  Rejected 0" not in summary:
        raise RuntimeError("unexpected summary")
    if expected not in summary or digest(path) != expected:
        raise RuntimeError("evidence mismatch")
    return elapsed, usage.ru_maxrss / 1024, int(match[1])


def benchmark(path: Path, count: int) -> None:
    subprocess.run(
        ["logsentinel", "generate", "--rows", str(count), "--seed", "42", "--output", str(path)],
        check=True,
    )
    original = digest(path)
    trials = [trial(path, count, original) for _ in range(3)]
    times, peaks, totals = zip(*trials, strict=True)
    if len(set(totals)) != 1:
        raise RuntimeError("inconsistent finding counts")
    median = statistics.median(times)
    print(
        f"{count} records, {totals[0]} leads, {median:.3f} s median, "
        f"{count / median:,.0f} events/s, {max(peaks):.2f} MiB peak RSS"
    )
    print(f"Trial times {times}, SHA-256 {original}")


if __name__ == "__main__":
    if sys.platform != "linux":
        raise SystemExit("The RSS conversion in this benchmark requires Linux.")
    with tempfile.TemporaryDirectory() as directory:
        for size in (10_000, 100_000):
            benchmark(Path(directory) / f"{size}.jsonl", size)
