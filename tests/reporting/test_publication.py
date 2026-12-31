import errno
import os

import pytest

from logsentinel.reporting import service
from logsentinel.reporting.integrity import PDF, REFERENCE, verify
from logsentinel.reporting.models import ReportError
from logsentinel.storage.connection import StoreError, connect

pytest.importorskip("reportlab")


def history(path):
    with connect(path) as db:
        return [
            r[0]
            for r in db.execute("SELECT action FROM audit WHERE actor='reporting' ORDER BY entry")
        ]


def test_pair(sample, tmp_path, monkeypatch):
    db, req, path = sample
    original = path.read_bytes()
    result = service.generate(db, req, tmp_path)
    uid = result.info.report_id
    folder = tmp_path / uid
    assert verify(folder / PDF, folder / REFERENCE) == result.info
    assert folder.stat().st_mode & 0o777 == 0o700
    assert all(p.stat().st_mode & 0o777 == 0o600 for p in folder.iterdir())
    assert [x.split()[0] for x in history(db)] == [
        "report.requested",
        "report.verified",
        "report.completed",
    ]
    assert result.info.pdf_sha256 in history(db)[-1]
    monkeypatch.setattr(service, "uuid4", lambda: __import__("uuid").UUID(uid))
    with pytest.raises(StoreError):
        service.generate(db, req, tmp_path)
    assert (folder / PDF).read_bytes() == result.pdf and path.read_bytes() == original


def test_unsafe(sample, tmp_path):
    db, req, _ = sample
    target = tmp_path / "link"
    target.symlink_to(tmp_path)
    shared = tmp_path / "open"
    shared.mkdir()
    shared.chmod(0o755)
    for dest in (target, shared, tmp_path / ".."):
        with pytest.raises((StoreError, ReportError)):
            service.generate(db, req, dest)
    assert history(db)[-1].startswith("report.failed")


@pytest.mark.parametrize(
    "fault", ["full", "interrupt", "permission", "audit", "substitution", "bytes"]
)
def test_failure(sample, tmp_path, monkeypatch, fault):
    path, req, _ = sample
    root = tmp_path / "out"
    root.mkdir(mode=0o700)
    link = os.link
    record = service._record

    def replace(stage, name, **kw):
        if name == REFERENCE:
            if fault == "interrupt":
                raise KeyboardInterrupt
            if fault == "permission":
                raise PermissionError
            if fault == "substitution":
                folder = next(root.iterdir())
                folder.rename(root / "moved")
                folder.symlink_to(root / "moved")
            if fault == "bytes":
                (next(root.iterdir()) / PDF).write_bytes(b"corrupt")
        return link(stage, name, **kw)

    def log(db, req, uid, event, digest=""):
        if fault == "audit" and event == "completed":
            raise StoreError("locked")
        record(db, req, uid, event, digest)

    def full(fd):
        raise OSError(errno.ENOSPC, "no space")

    if fault == "full":
        monkeypatch.setattr(os, "fsync", full)
    monkeypatch.setattr(os, "link", replace)
    monkeypatch.setattr(service, "_record", log)
    with pytest.raises((KeyboardInterrupt, StoreError, ReportError)):
        service.generate(path, req, root)
    assert history(path)[-1].startswith("report.failed")
    assert not any("completed" in item for item in history(path))
    assert not list(root.rglob("*.pdf")) and not list(root.rglob("*.json"))


@pytest.mark.parametrize("swap", ["manifest", "inode"])
def test_replace_after_staging(sample, tmp_path, monkeypatch, swap):
    from logsentinel.reporting.integrity import Manifest

    db, req, _ = sample

    def substitute(pdf, reference):
        if swap == "manifest":
            other = Manifest.model_validate_json(reference.read_bytes()).model_copy(
                update={"report_id": "0" * 32}
            )
            reference.write_bytes(other.encode())
        else:
            temp = pdf.with_suffix(".new")
            temp.write_bytes(pdf.read_bytes())
            temp.replace(pdf)
        return verify(pdf, reference)

    monkeypatch.setattr(service, "verify", substitute)
    with pytest.raises(ReportError, match="replaced"):
        service.generate(db, req, tmp_path)
    assert history(db)[-1].startswith("report.failed")
    assert bool(list(tmp_path.rglob("report.pdf"))) == (swap == "inode")
