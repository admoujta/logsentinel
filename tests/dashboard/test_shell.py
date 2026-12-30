import pytest

from logsentinel.dashboard.launcher import PACKAGE, SETTINGS, Workspace
from logsentinel.investigations.service import Cases
from logsentinel.storage.queries import Query

AppTest = pytest.importorskip("streamlit.testing.v1").AppTest


def start(monkeypatch, db, root=None, demo=False):
    monkeypatch.setenv(SETTINGS, Workspace(db=db, root=root, demo=demo).model_dump_json())
    app = AppTest.from_file(str(PACKAGE / "app.py"), default_timeout=20).run()
    assert not app.exception
    return app


def test_selection(seeded, monkeypatch):
    a = start(monkeypatch, seeded / "demo.db", demo=True)
    assert not a.error and len(a.get("plotly_chart")) == 4
    b = start(monkeypatch, seeded / "demo.db")
    assert b.info and not b.get("plotly_chart")
    svc = Cases(seeded / "demo.db")
    cases = svc.search(Query(view="cases"))
    for n in [1, 0, 2]:
        cid = cases[n]["case_id"]
        a.selectbox(key="active").select(cid).run()
        assert a.info and not a.get("plotly_chart")
        a.selectbox[1].select(svc.search(Query(view="runs", case_id=cid))[0]["run_id"]).run()
        assert len(a.get("plotly_chart")) == 4
    assert not b.run().get("plotly_chart")
