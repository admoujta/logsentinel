"""Fresh-process reporting trials against identical, closed synthetic stores."""

import json
import resource
import shutil
import subprocess
import sys
from pathlib import Path
from tempfile import TemporaryDirectory
from time import perf_counter
from unittest.mock import patch

from analysis import digest
from storage import WORKLOADS, inputs

from logsentinel.investigations.models import Details
from logsentinel.investigations.service import Cases
from logsentinel.reporting import service
from logsentinel.reporting.integrity import PDF, REFERENCE, verify
from logsentinel.reporting.models import Request
from logsentinel.storage.connection import status
from logsentinel.synthetic import generate


def trial(base: Path, name: str, kind: str, mode: str, cid: str, rid: str):
    from logsentinel.dashboard.reports import prepare
    from logsentinel.reporting import rendering

    sources = sorted(base.glob("*.jsonl"))
    before = [digest(p) for p in sources]
    timings = {}

    def timed(label, fn):
        def measure(*args):
            start = perf_counter()
            result = fn(*args)
            timings[label] = (perf_counter() - start) * 1000
            return result

        return measure

    req = Request(case_id=cid, run_id=rid, type=kind, summary=mode == "short")
    with TemporaryDirectory(dir=base) as directory:
        out = Path(directory)
        db = out / "trial.db"
        shutil.copy(base / "cases.db", db)
        with (
            patch.object(service, "snapshot", timed("snapshot_ms", service.snapshot)),
            patch.object(rendering, "render", timed("pdf_ms", rendering.render)),
        ):
            pair = timed("total_ms", service.generate)(db, req, out)
        folder = out / pair.info.report_id
        result = timed("verify_ms", verify)(folder / PDF, folder / REFERENCE)
        timed("download_ms", prepare)(pair)
        if (
            result != pair.info
            or sorted(before) != sorted(result.evidence)
            or before != [digest(p) for p in sources]
        ):
            raise RuntimeError("integrity failure")
        print(
            json.dumps(
                dict(
                    workload=name,
                    kind=kind,
                    mode=mode,
                    scope=result.scope,
                    pdf_bytes=result.pdf_bytes,
                    manifest_bytes=len(pair.reference),
                    pages=result.pages,
                    peak_mib=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
                    / (1048576 if sys.platform == "darwin" else 1024),
                    digests=before,
                    omitted=result.omitted,
                    **timings,
                )
            ),
            flush=True,
        )


def run(base: Path, name: str):
    if name == "control":
        evidence = [base / "control.jsonl"]
        generate(evidence[0], 8)
    else:
        evidence = inputs(base, name)
    path = base / "cases.db"
    status(path, initialize=True)
    svc = Cases(path, "synthetic.demo")
    cid = svc.create(Details(title="Synthetic reporting trial")).case_id
    for p in evidence:
        svc.import_source(cid, p)
    result = svc.analyze(cid)
    if result["events"] != WORKLOADS.get(name, 8):
        raise RuntimeError("unexpected workload")
    for kind in ("executive", "technical", "forensic"):
        if name == "control" and kind == "executive":
            continue
        modes = ["top"] if kind == "executive" else ["standard", "short"]
        for mode in ["full"] if name == "control" else modes:
            for _ in range(3):
                subprocess.run(
                    [sys.executable, __file__, str(base), name, kind, mode, cid, result["run_id"]],
                    check=True,
                )


if __name__ == "__main__":
    if len(sys.argv) > 1:
        trial(Path(sys.argv[1]), *sys.argv[2:])
    else:
        for workload in (*WORKLOADS, "control"):
            with TemporaryDirectory() as tmp:
                run(Path(tmp).resolve(), workload)
