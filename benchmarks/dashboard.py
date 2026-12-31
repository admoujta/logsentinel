"""Fresh-process AppTest timings against Phase 7.1 fixtures. No browser timings."""

import json
import os
import resource
import subprocess
import sys
from pathlib import Path
from statistics import median
from tempfile import TemporaryDirectory
from time import perf_counter


def measure(fn, repeats=7):
    times = []
    for _ in range(repeats):
        start = perf_counter()
        fn()
        times.append(1000 * (perf_counter() - start))
    return round(median(times), 3)


def trial(folder: Path, other: str):
    start = perf_counter()
    from streamlit.testing.v1 import AppTest

    from logsentinel.dashboard.launcher import PACKAGE, SETTINGS, Workspace
    from logsentinel.dashboard.queries import Scope, overview, timeline
    from logsentinel.investigations.service import Cases
    from logsentinel.storage.connection import connect
    from logsentinel.storage.queries import Query

    path = folder / "store.db"
    os.environ[SETTINGS] = Workspace(db=path, demo=True).model_dump_json()
    app = AppTest.from_file(str(PACKAGE / "app.py"), default_timeout=30).run()
    startup = 1000 * (perf_counter() - start)
    cid = app.session_state["active"]
    scope = Scope(case_id=cid, run_id=app.session_state["run_" + cid])
    svc = Cases(path)
    result = overview(path, scope)
    charts = [len(g.proto.spec.encode()) for g in app.get("plotly_chart")]
    if app.error or app.exception or len(charts) != 4:
        raise RuntimeError("incomplete overview")

    def open_store():
        with connect(path):
            pass

    def page(view, **filters):
        q = Query(view=view, limit=20, case_id=cid, **filters)
        return measure(lambda: svc.search(q))

    connection = measure(open_store)
    overview_ms = measure(lambda: overview(path, scope))
    with connect(path) as db:
        timeline_ms = measure(lambda: timeline(db, scope))
    finding = page("findings", rule_id="LS-004")
    risk = page("risk", offset=min(500, max(0, result["run"]["assessments"] - 20)))
    incidents = result["incidents"]
    detail = (
        page("incidents", run_id=scope.run_id, incident_id=incidents[0]["incident_id"])
        if incidents
        else None
    )
    render = measure(app.run, 3)
    if app.error or app.exception or len(app.get("plotly_chart")) != 4:
        raise RuntimeError("refresh failed")
    switch = measure(lambda: app.selectbox(key="active").select(other).run(), 1)
    if (
        app.error
        or app.exception
        or app.session_state["active"] != other
        or app.get("plotly_chart")
    ):
        raise RuntimeError("selection leak")
    return dict(
        start_ms=round(startup, 3),
        connect_ms=connection,
        overview_ms=overview_ms,
        timeline_ms=timeline_ms,
        render_ms=render,
        switch_ms=switch,
        finding_ms=finding,
        risk_ms=risk,
        detail_ms=detail,
        chart_bytes=charts,
        peak_mib=round(
            resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
            / (1048576 if sys.platform == "darwin" else 1024),
            2,
        ),
    )


def benchmark():
    from analysis import digest
    from storage import WORKLOADS, inputs

    from logsentinel.dashboard.demo import ACTOR, PRIMARY
    from logsentinel.investigations.models import Details
    from logsentinel.investigations.service import Cases
    from logsentinel.storage.connection import status

    for workload, expected in WORKLOADS.items():
        with TemporaryDirectory() as tmp:
            folder = Path(tmp).resolve()
            paths = inputs(folder, workload)
            hashes = [digest(p) for p in paths]
            dest = folder / "store.db"
            status(dest, initialize=True)
            svc = Cases(dest, ACTOR)
            other = svc.create(Details(title="Switch target")).case_id
            cid = svc.create(Details(title=PRIMARY)).case_id
            if [svc.import_source(cid, p)["digest"] for p in paths] != hashes:
                raise RuntimeError("registration mismatch")
            run = svc.analyze(cid)
            if run["events"] != expected:
                raise RuntimeError("wrong workload")
            samples = []
            for _ in range(3):
                if hashes != [digest(p) for p in paths]:
                    raise RuntimeError("preflight digest mismatch")
                out = subprocess.check_output([sys.executable, __file__, str(folder), other])
                if hashes != [digest(p) for p in paths]:
                    raise RuntimeError("postflight digest mismatch")
                samples.append(json.loads(out))
            medians = {
                k: median(s[k] for s in samples)
                for k, v in samples[0].items()
                if isinstance(v, float)
            }
            print(
                json.dumps(
                    dict(
                        workload=workload,
                        sha256=hashes,
                        events=expected,
                        incidents=run["incidents"],
                        trials=samples,
                        medians=medians,
                    )
                ),
                flush=True,
            )


if __name__ == "__main__":
    if len(sys.argv) == 1:
        benchmark()
    else:
        print(json.dumps(trial(Path(sys.argv[1]), sys.argv[2])))
