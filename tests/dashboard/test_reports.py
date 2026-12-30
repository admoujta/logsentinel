import pytest

from logsentinel.investigations.service import Cases
from logsentinel.storage.queries import Query

pytest.importorskip("streamlit")
reports = pytest.importorskip("logsentinel.dashboard.reports")


def test_optional(seeded, monkeypatch):
    from .test_shell import go, start

    monkeypatch.setattr(reports, "available", lambda name: False)
    a = start(monkeypatch, seeded / "demo.db", demo=True)
    go(a, "picture_as_pdf")
    assert "reporting" in a.info[0].value


def test_scoped_downloads(monkeypatch, seeded, tmp_path):
    pytest.importorskip("reportlab")
    from logsentinel.storage.connection import backup

    from .test_shell import go, start, submit

    db = tmp_path / "copy.db"
    backup(seeded / "demo.db", db)
    a = start(monkeypatch, db, demo=True)
    go(a, "picture_as_pdf")
    submit(a, "Generate report")
    assert not a.error
    result = a.session_state["report_pair"]
    assert result.pdf.startswith(b"%PDF") and result.info.options.profile == "redacted"
    a.run()
    assert a.session_state["report_pair"].info == result.info
    b = start(monkeypatch, db, demo=True)
    go(b, "picture_as_pdf")
    assert "report_pair" not in b.session_state
    cid = result.info.case_id
    svc = Cases(db)
    rid = svc.analyze(cid)["run_id"]
    a.run()
    a.selectbox(key="run_" + cid).select(rid).run()
    assert "report_pair" not in a.session_state
    next(w for w in a.selectbox if w.label == "Disclosure").select("detailed").run()
    submit(a, "Generate report")
    assert a.error and "report_pair" not in a.session_state
    a.checkbox[0].check()
    submit(a, "Generate report")
    assert a.session_state["report_pair"].info.run_id == rid
    next(w for w in a.selectbox if w.label == "Report type").select("technical").run()
    assert "report_pair" not in a.session_state
    next(w for w in a.selectbox if w.label == "Disclosure").select("redacted").run()
    submit(a, "Generate report")
    assert "report_pair" in a.session_state
    other = next(c for c in svc.search(Query(view="cases")) if c["case_id"] != cid)
    a.selectbox(key="active").select(other["case_id"]).run()
    assert "report_pair" not in a.session_state
