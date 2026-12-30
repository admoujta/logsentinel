import json
from datetime import UTC, datetime

import pytest
from pydantic import ValidationError

from logsentinel.investigations import service
from logsentinel.investigations.models import Details
from logsentinel.storage.connection import StoreError, connect, status
from logsentinel.storage.queries import Query, statement
from logsentinel.synthetic import generate


def populated(tmp_path):
    p = tmp_path / "case.db"
    status(p, initialize=True)
    cases = service.Cases(p)
    cid = cases.create(Details(title="hidden")).case_id
    src = tmp_path / "case.jsonl"
    generate(src, 8, 42)
    info = cases.import_source(cid, src)
    run = cases.analyze(cid)
    src.unlink()
    return cases, cid, info["digest"], run["run_id"]


def test_stored_results_and_pages(tmp_path):
    cases, cid, digest, run = populated(tmp_path)

    def read(view, **fields):
        return cases.search(Query(view=view, case_id=cid, **fields))

    (incident,) = read("incidents", digest=digest)
    uid = incident["result"]["incident_id"]
    assert read("incidents", incident_id=uid) == [incident]
    assert len(read("findings", incident_id=uid)) == 2
    assert len(read("findings", severity="high", rule_id="LS-003", digest=digest)) == 1
    assert len(read("runs", digest=digest)) == 1
    assert len(read("events", digest=digest)) == 8
    assert "locator" not in read("sources")[0]
    ranked = read("risk", run_id=run)
    assert [r["result"]["score"] for r in ranked] == [68, 13]
    assert read("risk", level="HIGH", min_score=68, max_score=68, digest=digest) == ranked[:1]
    assert read("risk", limit=1, offset=1) == ranked[1:]
    assert read("risk", incident_id=uid) == ranked[:1]
    assert not read("anomalies") and not read("models")
    assert read("history", run_id=run)[0]["action"] == "analyze"
    assert (
        cases.search(
            Query(
                view="cases",
                status="OPEN",
                since=datetime(2020, 1, 1, tzinfo=UTC),
                until=datetime(2100, 1, 1, tzinfo=UTC),
            )
        )[0]["case_id"]
        == cid
    )
    assert not read("events", until=datetime(1990, 1, 1, tzinfo=UTC))
    with pytest.raises(StoreError, match="unsupported_filter"):
        read("risk", rule_id="LS-002")
    second = cases.create(Details(title="empty")).case_id
    assert not cases.search(Query(view="findings", case_id=second, run_id=run))
    assert not cases.export(second)["latest_complete_run"]
    summary = cases.export(cid)
    assert summary["latest_complete_run"]["run_id"] == run and "hidden" not in json.dumps(summary)
    assert read("history")[0]["action"] == "export"
    with connect(cases.path) as db:
        for view, index, args in [
            ("risk", "risk_rank", {}),
            ("findings", "finding_rule", {"rule_id": "LS-003"}),
        ]:
            sql, params = statement(Query(view=view, case_id=cid, **args))
            plan = [r[3] for r in db.execute("EXPLAIN QUERY PLAN " + sql, params)]
            assert any(index in line for line in plan)


@pytest.mark.parametrize(
    "fields",
    [
        dict(view="cases", case_id="a" * 32),
        dict(view="findings"),
        dict(view="events; DROP TABLE cases"),
        dict(limit=101),
        dict(limit=True),
        dict(offset=-1),
        dict(severity="x' OR 1=1"),
        dict(digest="x" * 64),
        dict(min_score=2, max_score=1),
        dict(since=datetime(2026, 1, 1)),
        dict(since=datetime(2026, 1, 1, tzinfo=UTC), until=datetime(2025, 1, 1, tzinfo=UTC)),
    ],
)
def test_invalid_queries(fields):
    with pytest.raises(ValidationError):
        Query(**({"view": "cases"} | fields))


def test_output_limits(tmp_path, monkeypatch):
    cases, cid, _, _ = populated(tmp_path)
    monkeypatch.setattr(service, "summary", lambda *a: dict(oversize="x" * 8192))
    with pytest.raises(StoreError, match="export_limit"):
        cases.export(cid)
    with connect(cases.path) as db:
        db.execute(
            "INSERT INTO findings SELECT case_id, run_id, 'more'||finding_id, digest, "
            "rule_id, rule_version, severity, observed,payload FROM findings"
        )
        db.execute("UPDATE findings SET payload=?", (json.dumps("x" * 800000),))
    with pytest.raises(StoreError, match="page_bytes"):
        cases.search(Query(view="findings", case_id=cid))
