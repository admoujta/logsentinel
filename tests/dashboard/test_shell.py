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
    a.selectbox[0].select("T1110.003").run()
    assert not any(b.label == "Inspect incident" for b in a.button)
    assert not a.error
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


def test_session_guards(monkeypatch, tmp_path):
    import sqlite3

    from logsentinel.storage.connection import status

    db = tmp_path / "store.db"
    status(db, initialize=True)
    monkeypatch.setenv(SETTINGS, Workspace(db=db, port=8501).model_dump_json())
    a = AppTest.from_file(str(PACKAGE / "app.py")).run()
    assert "loopback" in a.error[0].value and not a.selectbox
    a = start(monkeypatch, db, demo=True)
    assert not a.session_state["active"]
    with sqlite3.connect(db) as writer:
        writer.execute("BEGIN EXCLUSIVE")
        a.run()
        assert a.error and str(tmp_path) not in a.error[0].value
    assert not a.run().error
    db.rename(tmp_path / "old.db")
    assert "unavailable" in a.run().error[0].value
    status(db, initialize=True)
    assert "replaced" in a.run().error[0].value


def test_older_selection_and_failed_attempt(monkeypatch, tmp_path):
    from logsentinel.investigations.models import Details
    from logsentinel.storage.connection import StoreError, status

    db = tmp_path / "db.sqlite"
    status(db, initialize=True)
    svc = Cases(db)
    cid = svc.create(Details(title="Old")).case_id
    with pytest.raises(StoreError):
        svc.analyze(cid)
    rid = svc.search(Query(view="runs", case_id=cid))[0]["run_id"]
    a = start(monkeypatch, db)
    a.selectbox[0].select(cid).run()
    a.selectbox[1].select(rid).run()
    assert a.warning and not a.get("plotly_chart")
    for n in range(50):
        svc.create(Details(title=f"Other {n}"))
        with pytest.raises(StoreError):
            svc.analyze(cid)
    a.run()
    assert not a.error and a.selectbox[1].value == rid
    go(a, "folder_open")
    submit(a, "Apply transition")
    submit(a, "Apply transition")
    assert svc.show(cid).status == "RESOLVED"
    go(a, "fingerprint")
    assert not a.checkbox
    go(a, "folder_open")
    submit(a, "Apply transition")
    assert svc.show(cid).status == "CLOSED"
    submit(a, "Apply transition")
    assert svc.show(cid).status == "IN_PROGRESS"


def test_quiet_run_and_disabled_ml(monkeypatch, tmp_path):
    from logsentinel.dashboard import workflows
    from logsentinel.investigations.models import Details
    from logsentinel.storage.connection import status
    from logsentinel.synthetic import generate

    db = tmp_path / "db.sqlite"
    status(db, initialize=True)
    svc = Cases(db)
    cid = svc.create(Details(title="Empty alerts")).case_id
    source = tmp_path / "safe.firewall"
    generate(source, 4)
    svc.import_source(cid, source)
    rid = svc.analyze(cid)["run_id"]
    a = start(monkeypatch, db, tmp_path)
    a.selectbox[0].select(cid).run()
    a.selectbox[1].select(rid).run()
    assert not a.error and len(a.get("plotly_chart")) == 3
    go(a, "grid_view")
    go(a, "neurology")
    assert a.info
    monkeypatch.setattr(workflows, "available", lambda *args: False)
    go(a, "folder_open")
    assert a.info and not any("Authorize" in b.label for b in a.button)


def test_authorized_ml(monkeypatch, tmp_path, seeded):
    pytest.importorskip("sklearn")
    from logsentinel.investigations.models import Details
    from logsentinel.ml.config import MLConfig
    from logsentinel.storage.connection import status

    db = tmp_path / "db.sqlite"
    status(db, initialize=True)
    svc = Cases(db)
    cid = svc.create(Details(title="ML study")).case_id
    train = tmp_path / "train.jsonl"
    valid = tmp_path / "valid.jsonl"
    source = tmp_path / "edge.jsonl"
    lines = (seeded / "baseline.jsonl").read_bytes().splitlines(keepends=True)
    train.write_bytes(b"".join(lines[:9000]))
    valid.write_bytes(b"".join(lines[9000:]))
    # A single earlier deny is below the rule threshold.
    data = (seeded / "edge-18-0.jsonl").read_bytes()
    source.write_bytes(data.replace(b"firewall_allow", b"firewall_deny", 1))
    svc.import_source(cid, source)
    quiet = svc.analyze_ml(cid, (train,), (valid,), config=MLConfig(threshold=1.0))
    a = start(monkeypatch, db, tmp_path)
    a.selectbox[0].select(cid).run()
    a.selectbox[1].select(quiet["run_id"]).run()
    go(a, "neurology")
    assert a.info
    go(a, "folder_open")
    for x in a.text_input:
        if x.label.startswith("Training"):
            x.input(train.name)
        if x.label.startswith("Calibration"):
            x.input(valid.name)
    submit(a, "Authorize experimental ML")
    assert a.success and len(svc.search(Query(view="runs", case_id=cid))) == 2
    go(a, "neurology")
    assert len(a.get("plotly_chart")) == 2

    flagged = svc.analyze_ml(cid, (train,), (valid,), config=MLConfig(threshold=0.0))
    button(a, "Refresh").click().run()
    a.selectbox(key="run_" + cid).select(flagged["run_id"]).run()
    assert len(a.get("plotly_chart")) == 2
    assert not any(x.label == "Corroborating finding" for x in a.selectbox)
    assert not a.error


def test_empty_anomaly_page_and_recovery(seeded, monkeypatch):
    pytest.importorskip("sklearn")
    from logsentinel.dashboard.components import SIZE

    a = start(monkeypatch, seeded / "demo.db", demo=True)
    go(a, "neurology")
    a.button(key="next_anomalies").click().run()
    assert a.button(key="next_anomalies").disabled
    # Restore a stale cursor one page beyond the last flagged window.
    scope, offset = a.session_state["offset_anomalies"]
    a.session_state["offset_anomalies"] = (scope, offset + SIZE)
    a.run()
    assert not a.exception and not a.error
    assert any("No flagged windows on this page" in msg.value for msg in a.info)
    assert not any(s.label == "Inspect flagged window" for s in a.selectbox)
    assert not any(b.label == "Inspect finding" for b in a.button)

    a.button(key="prev_anomalies").click().run()
    assert not a.error and any(s.label == "Inspect flagged window" for s in a.selectbox)


def test_zero_anomalies_after_run_change(tmp_path, seeded, monkeypatch):
    pytest.importorskip("sklearn")
    from logsentinel.investigations.models import Details
    from logsentinel.ml.config import MLConfig
    from logsentinel.storage.connection import status

    db = tmp_path / "runs.db"
    status(db, initialize=True)
    svc = Cases(db)
    cid = svc.create(Details(title="Window selection")).case_id
    svc.import_source(cid, seeded / "edge-18-0.jsonl")
    history = (seeded / "baseline.jsonl",)
    flagged = svc.analyze_ml(cid, history, config=MLConfig(threshold=0.0))
    quiet = svc.analyze_ml(cid, history, config=MLConfig(threshold=1.0))
    assert flagged["anomalies"] and not quiet["anomalies"]

    a = start(monkeypatch, db)
    a.selectbox(key="active").select(cid).run()
    a.selectbox(key="run_" + cid).select(flagged["run_id"]).run()
    go(a, "neurology")
    assert any(s.label == "Inspect flagged window" for s in a.selectbox)
    a.selectbox(key="run_" + cid).select(quiet["run_id"]).run()
    assert not a.error and not a.exception and not a.get("plotly_chart")
    assert any("No stored anomalies" in msg.value for msg in a.info)
    assert not any(s.label == "Inspect flagged window" for s in a.selectbox)
    assert not any(b.label == "Inspect finding" for b in a.button)


def test_missing_run_then_case_after_restore(tmp_path, monkeypatch):
    import sqlite3
    from contextlib import closing

    from logsentinel.investigations.models import Details
    from logsentinel.storage.connection import backup, status
    from logsentinel.synthetic import generate

    db = tmp_path / "workspace.db"
    status(db, initialize=True)
    empty = tmp_path / "empty.backup"
    before_run = tmp_path / "case.backup"
    backup(db, empty)
    svc = Cases(db)
    cid = svc.create(Details(title="Previous snapshot")).case_id
    source = tmp_path / "sample.jsonl"
    generate(source, 48)
    svc.import_source(cid, source)
    backup(db, before_run)
    rid = svc.analyze(cid)["run_id"]
    a = start(monkeypatch, db)
    a.selectbox(key="active").select(cid).run()
    a.selectbox(key="run_" + cid).select(rid).run()
    go(a, "hub")
    assert button(a, "Inspect finding")

    # Simulate in-place loss of selected rows without replacing the database inode.
    for snapshot, key in [(before_run, "run_" + cid), (empty, "active")]:
        with closing(sqlite3.connect(snapshot)) as src, closing(sqlite3.connect(db)) as dst:
            src.backup(dst)
        a.run()
        assert not a.error and not a.exception and a.info
        assert any("no longer available" in msg.value for msg in a.warning)
        assert a.selectbox(key=key).value is None
        assert not any(b.label == "Inspect finding" for b in a.button)
        assert not a.run().error


def test_scope_change_and_invalidated_drilldowns(seeded, monkeypatch):
    db = seeded / "demo.db"
    svc = Cases(db)
    a = start(monkeypatch, db, demo=True)
    go(a, "grid_view")
    a.button(key="next_findings").click().run()
    previous = a.selectbox[2].value

    cid = svc.search(Query(view="cases"))[1]["case_id"]
    a.selectbox(key="active").select(cid).run()
    assert a.info and not any(b.label == "Inspect finding" for b in a.button)
    rid = svc.search(Query(view="runs", case_id=cid))[0]["run_id"]
    a.selectbox(key="run_" + cid).select(rid).run()
    assert not a.error and a.session_state["offset_findings"][1] == 0
    fid = a.selectbox[2].value
    assert fid != previous
    assert svc.search(Query(view="findings", case_id=cid, run_id=rid, finding_id=fid))
    button(a, "Inspect incident").click().run()
    assert fid in a.selectbox[1].options
    a.text_input[0].input("0" * 64).run()
    assert not a.error and not any(b.label == "Inspect finding" for b in a.button)

    go(a, "grid_view")
    button(a, "Inspect finding").click().run()
    assert a.text_input[0].value == fid
    a.selectbox[0].select("critical").run()
    assert not a.error and not any(s.label == "Inspect finding" for s in a.selectbox)


def test_failed_case_lookup_does_not_clear_selection_as_missing(seeded, monkeypatch):
    from logsentinel.storage.connection import StoreError

    a = start(monkeypatch, seeded / "demo.db", demo=True)
    # Opening an ID outside the sidebar list requires a separate storage lookup.
    a.session_state["pending"] = {"active": "0" * 32}

    def unavailable(self, case_id):
        raise StoreError("database_locked")

    monkeypatch.setattr(Cases, "show", unavailable)
    a.run()
    assert a.error and not a.warning
    assert not a.get("plotly_chart")
