import json
from io import BytesIO

import pytest

from logsentinel.investigations.models import Details
from logsentinel.investigations.service import Cases
from logsentinel.reporting.models import ReportError
from logsentinel.reporting.snapshots import snapshot
from logsentinel.synthetic import generate

pdf = pytest.importorskip("pypdf")
pytest.importorskip("reportlab")
layout = pytest.importorskip("logsentinel.reporting.layout")
rendering = pytest.importorskip("logsentinel.reporting.rendering")

STAMP = "2026-01-01T12:00:00+00:00"


def read(s):
    data, n = rendering.render(s, "b" * 32, STAMP)
    reader = pdf.PdfReader(BytesIO(data))
    assert n == len(reader.pages) >= 2
    assert reader.metadata.author == "LogSentinel"
    assert not set(reader.trailer["/Root"]) & {"/OpenAction", "/Names", "/AA"}
    for page in reader.pages:
        assert not page.get("/Annots")
        assert not page["/Resources"].get("/XObject")
    return reader, "\n".join(p.extract_text() for p in reader.pages), data


@pytest.mark.parametrize("kind", ["technical", "forensic", "executive"])
def test_reports(sample, kind):
    db, req, _ = sample
    s = snapshot(db, req.model_copy(update={"type": kind}))
    reader, text, raw = read(s)
    assert req.run_id in text and "LS-003" in text and "CONFIDENTIAL" in text
    assert "3 findings" in text and "Observed patterns" in text
    streams = b"".join(p.get_contents().get_data() for p in reader.pages)
    for value in ("secret.invalid", "demo-host", "demo-user", "192.0.2.", "private.jsonl", str(db)):
        assert value not in text + str(reader.metadata)
        assert value.encode() not in streams + raw
    if kind == "executive":
        assert "First leads" in text
    else:
        assert "No ML" in text and "User-" in text and "Risk contributions" in text
        assert s.sources[0]["digest"] in "".join(text.split())
        assert ("Case audit history" in text) == (kind == "forensic")


def test_detailed_unicode_and_limits(sample, monkeypatch):
    path, req, _ = sample
    s = snapshot(path, req.model_copy(update={"profile": "detailed", "authorize_detailed": True}))
    _, text, _ = read(s)
    assert "Privé <a href=" in text and "[U+6771]" in text and "demo-host" in text
    for field in ("PAGE_LIMIT", "PDF_LIMIT"):
        with monkeypatch.context() as m, pytest.raises(ReportError):
            m.setattr(layout, field, 1)
            read(s)
    row = s.details["assessments"][0]
    a = json.loads(row["payload"])
    a["score"] += 1
    row["payload"] = json.dumps(a)
    with pytest.raises(ReportError, match="score_mismatch"):
        read(s)


def test_empty_and_pagination(sample):
    path, req, _ = sample
    svc = Cases(path)
    for ext, count in (("firewall", 2), ("jsonl", 480)):
        source = path.with_suffix("." + ext)
        generate(source, count)
        cid = svc.create(Details(title="Synthetic")).case_id
        svc.import_source(cid, source)
        s = snapshot(
            path, req.model_copy(update={"case_id": cid, "run_id": svc.analyze(cid)["run_id"]})
        )
        _, text, _ = read(s)
        if ext == "firewall":
            assert "No records" in text
        else:
            assert s.omitted and "Bounded summary" in text
            assert text.count("Source / ordinals") > 1


@pytest.mark.parametrize(
    ("text", "reason"), [("x" * 4097, "text_limit"), ("x\n" * 90, "row_limit")]
)
def test_oversized_stored_payload(sample, text, reason):
    path, req, _ = sample
    s = snapshot(path, req)
    row = s.details["incidents"][0]
    incident = json.loads(row["payload"])
    incident["links"][0]["reason"] = text
    row["payload"] = json.dumps(incident)
    with pytest.raises(ReportError, match=reason):
        read(s)


def test_real_ml_history(tmp_path):
    pytest.importorskip("sklearn")
    from logsentinel.dashboard.demo import seed
    from logsentinel.reporting.models import Request
    from logsentinel.reporting.service import generate
    from logsentinel.storage.queries import Query

    root = tmp_path / "demo"
    seed(root, True)
    path = root / "demo.db"
    svc = Cases(path)
    case = svc.search(Query(view="cases"))[0]
    cid = case["case_id"]
    run = svc.search(Query(view="runs", case_id=cid))[0]
    req = Request(type="technical", case_id=cid, run_id=run["run_id"], summary=True)
    pair = generate(path, req)
    text = " ".join(page.extract_text() for page in pdf.PdfReader(BytesIO(pair.pdf)).pages)
    assert pair.info.ml_history["training"][0] in "".join(text.split())
    assert "20%" in text and "99.17%" in text and "19 flagged" in text
    assert "demo-ops" not in text


def test_forensic_pagination(sample):
    from logsentinel.reporting.service import generate as publish

    path, req, _ = sample
    for _ in range(3):
        publish(path, req)
    s = snapshot(path, req.model_copy(update={"type": "forensic", "summary": True}))
    reader, _, _ = read(s)
    pages = [p.extract_text() for p in reader.pages]
    assert any("No legal admissibility" in p and "Case audit history" in p for p in pages)
    assert any("Correlated incident timelines" in p and "Incident ID" in p for p in pages)
