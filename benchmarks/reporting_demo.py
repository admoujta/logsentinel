"""Generate four real synthetic examples in a new private directory."""

import json
import sys
from pathlib import Path

from logsentinel.dashboard.demo import seed
from logsentinel.evidence import _parent
from logsentinel.investigations.service import Cases
from logsentinel.reporting.integrity import PDF, REFERENCE, verify
from logsentinel.reporting.models import Request
from logsentinel.reporting.service import generate
from logsentinel.storage.queries import Query


def examples(root: Path):
    with _parent(root):
        root.mkdir(mode=0o700)
    seed(root / "training", ml=True)
    db = root / "training/demo.db"
    svc = Cases(db)
    cid = svc.search(Query(view="cases"))[0]["case_id"]
    run = svc.search(Query(view="runs", case_id=cid))[0]
    if run["kind"] != "ml" or not run["anomalies"]:
        raise RuntimeError("missing ML run")
    for kind in ("executive", "technical", "forensic", "redacted"):
        detailed = kind != "redacted"
        req = Request(
            case_id=cid,
            run_id=run["run_id"],
            type=kind if detailed else "technical",
            verify_evidence=True,
            profile="detailed" if detailed else "redacted",
            authorize_detailed=detailed,
            summary=kind in ("technical", "forensic"),
        )
        dest = root / kind
        dest.mkdir(mode=0o700)
        result = generate(db, req, dest)
        folder = dest / result.info.report_id
        info = verify(folder / PDF, folder / REFERENCE)
        if info != result.info or set(info.evidence.values()) != {"matched at read"}:
            raise RuntimeError("verification failed")
        print(json.dumps({"example": kind, **info.model_dump(mode="json")}), flush=True)


if __name__ == "__main__":
    examples(Path(sys.argv[1]).absolute())
