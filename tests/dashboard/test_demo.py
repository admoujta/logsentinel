from typer.testing import CliRunner

from logsentinel.cli import app
from logsentinel.dashboard import demo
from logsentinel.investigations.service import Cases
from logsentinel.storage.queries import Query


def test_seeding(seeded, tmp_path, monkeypatch):
    db = Cases(seeded / "demo.db")
    rows = db.search(Query(view="cases"))
    assert len(rows) == 3 and rows[0]["title"] == demo.PRIMARY
    runs = db.search(Query(view="runs", case_id=rows[0]["case_id"]))
    assert runs[0]["findings"] == 98 and runs[0]["incidents"] == 28
    assert runs[0]["assessments"] == 54
    assert len(runs) == 1 + demo.available("sklearn")
    args = ["dashboard-demo", "--directory"]
    runner = CliRunner()
    assert runner.invoke(app, [*args, str(seeded)]).exit_code == 2
    monkeypatch.setattr(demo, "available", lambda *names: False)
    dest = tmp_path / "new"
    assert runner.invoke(app, [*args, str(dest), "--with-ml"]).exit_code == 2
    assert runner.invoke(app, [*args, str(dest)]).exit_code == 0
    assert (dest / "edge-18-0.jsonl").read_bytes() == (seeded / "edge-18-0.jsonl").read_bytes()
