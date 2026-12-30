"""Publish only validated pairs. A completion audit is required before returning."""

import os
from collections.abc import Iterator
from contextlib import contextmanager, nullcontext, suppress
from pathlib import Path
from uuid import uuid4

from logsentinel.evidence import _parent
from logsentinel.reporting.integrity import PDF, REFERENCE, Bundle, pack, validate, verify
from logsentinel.reporting.models import ReportError, Request
from logsentinel.reporting.snapshots import completed, snapshot
from logsentinel.storage.connection import BoundConnection, connect, transaction
from logsentinel.storage.migrations import now
from logsentinel.storage.repositories import audit


def _same(parent: int, name: str, identity: os.stat_result) -> bool:
    return os.path.samestat(identity, os.stat(name, dir_fd=parent, follow_symlinks=False))


@contextmanager
def publish(root: Path, bundle: Bundle) -> Iterator[None]:
    """Reserve a private directory. The linked manifest is the last filesystem step."""
    folder = root / bundle.info.report_id
    with _parent(folder) as parent:
        info = os.fstat(parent)
        if info.st_uid != os.getuid() or info.st_mode & 0o077:
            raise ReportError("private_directory_required")
        os.mkdir(folder.name, 0o700, dir_fd=parent)
        fd = os.open(folder.name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent)
        original = os.fstat(fd)
        owned = {}
        success = False
        try:
            for name, data in ((PDF, bundle.pdf), (REFERENCE, bundle.reference)):
                stage = "." + name
                flags = os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW
                with os.fdopen(os.open(stage, flags, 0o600, dir_fd=fd), "wb") as stream:
                    owned[stage] = os.fstat(stream.fileno())
                    stream.write(data)
                    stream.flush()
                    os.fsync(stream.fileno())
                os.link(stage, name, src_dir_fd=fd, dst_dir_fd=fd, follow_symlinks=False)
                owned[name] = owned[stage]
                os.unlink(stage, dir_fd=fd)
                del owned[stage]
            os.fsync(fd)
            if verify(folder / PDF, folder / REFERENCE) != bundle.info:
                raise ReportError("pair_replaced")
            with _parent(folder / PDF) as current:
                if not os.path.samestat(original, os.fstat(current)) or any(
                    not _same(fd, k, v) for k, v in owned.items()
                ):
                    raise ReportError("destination_replaced")
            yield
            success = True
        finally:
            if not success:
                for name, identity in reversed(owned.items()):
                    with suppress(OSError):
                        if _same(fd, name, identity):
                            os.unlink(name, dir_fd=fd)
                with suppress(OSError):
                    if _same(parent, folder.name, original):
                        os.rmdir(folder.name, dir_fd=parent)
            os.close(fd)


def _record(db: BoundConnection, req: Request, uid: str, event: str, digest: str = "") -> None:
    # audit.digest is a foreign key to a source. Keep the PDF hash in the action.
    action = f"report.{event} {uid} {req.type} {req.profile} {digest}".rstrip()
    audit(db, req.case_id, "reporting", action, "FAILED" if event == "failed" else "OK", req.run_id)


def generate(path: Path, req: Request, root: Path | None = None) -> Bundle:
    # Validate even programmatic copies before allowing detailed disclosure.
    req = Request.model_validate(req.model_dump())
    uid = uuid4().hex
    with connect(path) as db:
        with transaction(db):
            completed(db, req)
            _record(db, req, uid, "requested")
        try:
            from logsentinel.reporting.rendering import render

            stamp = now()
            s = snapshot(path, req)
            db.verify_path()
            bundle = pack(s, uid, stamp, *render(s, uid, stamp))
            info = validate(bundle.pdf, bundle.reference)
            with publish(root, bundle) if root is not None else nullcontext(), transaction(db):
                _record(db, req, uid, "verified", info.pdf_sha256)
                _record(db, req, uid, "completed", info.pdf_sha256)
        except (Exception, KeyboardInterrupt):
            with suppress(Exception), transaction(db):
                _record(db, req, uid, "failed")
            raise
    return bundle
