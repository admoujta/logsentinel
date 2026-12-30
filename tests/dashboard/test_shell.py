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


def go(a, icon):
    a.button(key="nav_" + icon).click().run()
    assert not a.exception and not a.error


def button(a, label):
    return next(b for b in a.button if b.label == label)


def submit(a, label):
    next(c for c in a.checkbox if c.key and c.key.startswith("confirm_" + label)).check()
    button(a, label).click().run()
    assert not a.exception


def test_workflow(monkeypatch, tmp_path, seeded):
    db = tmp_path / "workspace.db"
    a = start(monkeypatch, db, seeded)
    assert a.info
    go(a, "settings")
    button(a, "Initialize database").click().run()
    assert a.warning and not db.exists()
    submit(a, "Initialize database")
    assert db.exists()
    go(a, "folder_open")
    payload = '<img src="https://invalid.example/" onerror="alert(1)">'
    a.text_input[0].input(payload)
    submit(a, "Create investigation")
    cid = a.session_state["active"]
    svc = Cases(db)
    assert svc.show(cid).title == payload
    assert payload not in str([x.proto.body for x in a.get("html")])
    submit(a, "Apply transition")
    assert svc.show(cid).status == "IN_PROGRESS"
    next(x for x in reversed(a.text_input) if x.value == payload).input("Recovered")
    submit(a, "Save metadata")
    assert svc.show(cid).title == "Recovered"
    button(a, "Inspect evidence").click().run()
    for path in ("../danger", "edge-18-0.jsonl", "edge-18-0.jsonl"):
        a.text_input[0].input(path)
        submit(a, "Import source")
        assert bool(a.error) == path.startswith(".")
    assert "Existing digest" in a.success[0].value
    assert len(svc.search(Query(view="sources", case_id=cid))) == 1
    go(a, "folder_open")
    submit(a, "Run analysis")
    assert a.success
    a.run()
    assert len(svc.search(Query(view="runs", case_id=cid))) == 1
    button(a, "Open run").click().run()
    assert len(a.get("plotly_chart")) == 4
    go(a, "history")
    a.radio[0].set_value("FAILED").run()
    assert not a.error
    go(a, "settings")
    submit(a, "Create backup")
    assert len(list(tmp_path.glob("backups/*.backup"))) == 1


def test_drilldowns(seeded, monkeypatch):
    a = start(monkeypatch, seeded / "demo.db", demo=True)
    go(a, "radar")
    a.button(key="next_findings").click().run()
    assert a.session_state["offset_findings"][1] == 15
    a.button(key="prev_findings").click().run()
    a.selectbox[0].select("critical").run()
    assert not a.error and len(a.selectbox) == 4
    a.text_input[0].input("invalid").run()
    assert a.error
    go(a, "hub")
    fid = a.selectbox[1].value
    button(a, "Inspect finding").click().run()
    assert not a.error and a.text_input[0].value == fid
    go(a, "hub")
    iid = a.selectbox[0].value
    button(a, "Related assessment").click().run()
    assert not a.error and a.text_input[0].value == iid
    assert len(a.get("plotly_chart")) == 3
    a.slider[0].set_range(0, 1).run()
    assert len(a.get("plotly_chart")) == 2
    go(a, "hub")
    a.text_input[0].input("0" * 64).run()
    assert not a.get("plotly_chart")


def test_signal_views(seeded, monkeypatch):
    a = start(monkeypatch, seeded / "demo.db", demo=True)
    go(a, "grid_view")
    button(a, "Inspect incident").click().run()
    assert a.text_input[0].value
    go(a, "grid_view")
    button(a, "Inspect finding").click().run()
    assert a.text_input[0].value
    go(a, "grid_view")
    a.selectbox[1].select("LS-005").run()
    from logsentinel.dashboard import signals

    monkeypatch.setattr(signals, "available", lambda *args: False)
    go(a, "neurology")
    assert a.info
    if a.get("plotly_chart"):
        assert len(a.get("plotly_chart")) == 2
        button(a, "Inspect finding").click().run()
        assert a.text_input[0].value
    go(a, "folder_open")
    button(a, "Activate case").click().run()
    assert not a.error
