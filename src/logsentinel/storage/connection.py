"""One private, bounded connection per operation on trusted local POSIX storage."""

import os
import sqlite3
import stat
from collections.abc import Iterator
from contextlib import closing, contextmanager
from pathlib import Path
from time import monotonic
from uuid import uuid4

from logsentinel.evidence import IngestionError, _parent
from logsentinel.storage.migrations import SCRIPTS, StoreError, migrate

MAX_BYTES = 2**31
BUSY_MS = 1500


@contextmanager
def _directory(path: Path, create: bool) -> Iterator[int]:
    if path.suffix not in {".db", ".sqlite", ".sqlite3", ".backup"}:
        raise StoreError("database_suffix")
    with _parent(path, create=create) as parent:
        folder = os.fstat(parent)
        if folder.st_uid != os.getuid() or folder.st_mode & 0o022:
            raise StoreError("unsafe_directory")
        for suffix in ("-journal", "-wal", "-shm"):
            if os.path.lexists(str(path) + suffix):
                raise StoreError("database_busy_or_sidecar")
        yield parent


def _prepare(path: Path, create: bool, exclusive: bool) -> tuple[bool, os.stat_result]:
    with _directory(path, create) as parent:
        fresh = False
        if create:
            try:
                fd = os.open(
                    path.name,
                    os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW,
                    0o600,
                    dir_fd=parent,
                )
            except FileExistsError:
                if exclusive:
                    raise StoreError("destination_exists") from None
            else:
                os.close(fd)
                fresh = True
        info = os.stat(path.name, dir_fd=parent, follow_symlinks=False)
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_nlink != 1
            or info.st_uid != os.getuid()
            or info.st_mode & 0o077
            or info.st_size > MAX_BYTES
        ):
            raise StoreError("unsafe_database")
        return fresh, info


class BoundConnection(sqlite3.Connection):
    path: Path
    original: os.stat_result

    def verify_path(self) -> None:
        with _parent(self.path) as parent:
            current = os.stat(self.path.name, dir_fd=parent, follow_symlinks=False)
            if (
                not os.path.samestat(self.original, current)
                or current.st_nlink != 1
                or current.st_mode & 0o077
                or current.st_uid != os.getuid()
            ):
                raise StoreError("database_replaced")


@contextmanager
def connect(
    path: Path, *, initialize: bool = False, destination: bool = False
) -> Iterator[BoundConnection]:
    """Never let SQLite create a missing target or reinterpret a path as a URI."""
    try:
        if sqlite3.sqlite_version_info < (3, 31, 0):
            raise StoreError("unsupported_sqlite")
        fresh, identity = _prepare(path, initialize or destination, destination)
        uri = path.absolute().as_uri() + "?mode=rw"
        with closing(
            sqlite3.connect(
                uri, uri=True, factory=BoundConnection, isolation_level=None, timeout=BUSY_MS / 1000
            )
        ) as db:
            db.path, db.original = path, identity
            db.verify_path()
            db.row_factory = sqlite3.Row
            db.setconfig(sqlite3.SQLITE_DBCONFIG_DEFENSIVE, True)
            db.setconfig(sqlite3.SQLITE_DBCONFIG_ENABLE_LOAD_EXTENSION, False)
            db.setconfig(sqlite3.SQLITE_DBCONFIG_ENABLE_VIEW, False)
            db.setconfig(sqlite3.SQLITE_DBCONFIG_ENABLE_TRIGGER, False)
            db.setlimit(sqlite3.SQLITE_LIMIT_ATTACHED, 0)
            db.setlimit(sqlite3.SQLITE_LIMIT_SQL_LENGTH, 65536)
            db.setlimit(sqlite3.SQLITE_LIMIT_LENGTH, 2**20)
            db.execute("PRAGMA trusted_schema=OFF")
            db.setconfig(sqlite3.SQLITE_DBCONFIG_ENABLE_FKEY, True)
            if not db.getconfig(sqlite3.SQLITE_DBCONFIG_ENABLE_FKEY):
                raise StoreError("foreign_keys_unavailable")
            if fresh and initialize:
                # Keep typical WITHOUT ROWID snapshots in the B-tree, without a VACUUM.
                db.execute("PRAGMA page_size=16384")
            db.execute("PRAGMA synchronous=FULL")
            db.execute("PRAGMA temp_store=MEMORY")
            if db.execute("PRAGMA journal_mode").fetchone()[0] != "delete":
                raise StoreError("unsupported_journal")
            page = db.execute("PRAGMA page_size").fetchone()[0]
            db.execute(f"PRAGMA max_page_count={MAX_BYTES // page}")
            if not destination:
                with transaction(db, write=initialize):
                    migrate(db, fresh=fresh, upgrade=initialize)
            yield db
            db.verify_path()
    except (OSError, sqlite3.Error, IngestionError, OverflowError, UnicodeError) as exc:
        code = getattr(exc, "sqlite_errorcode", 0)
        if code & 255 in (sqlite3.SQLITE_BUSY, sqlite3.SQLITE_LOCKED):
            raise StoreError("database_locked") from None
        raise StoreError("database_unavailable") from None


@contextmanager
def transaction(db: BoundConnection, *, write: bool = True) -> Iterator[None]:
    db.execute("BEGIN IMMEDIATE" if write else "BEGIN")
    try:
        yield
        db.verify_path()
        db.execute("COMMIT")
    finally:
        if db.in_transaction:
            db.rollback()


def _check(db: sqlite3.Connection) -> None:
    if (
        db.execute("PRAGMA integrity_check(1)").fetchone()[0] != "ok"
        or db.execute("PRAGMA foreign_key_check").fetchone()
    ):
        raise StoreError("integrity_failed")


def status(path: Path, *, initialize: bool = False) -> dict:
    with connect(path, initialize=initialize) as db, transaction(db, write=False):
        _check(db)
        return dict(
            schema=len(SCRIPTS),
            integrity="ok",
            sqlite=sqlite3.sqlite_version,
            cases=db.execute("SELECT count(*) FROM cases").fetchone()[0],
        )


@contextmanager
def _staged_backup(src: BoundConnection, stage: Path, parent: int) -> Iterator[None]:
    original = None
    try:
        with transaction(src, write=False):
            _check(src)
            with connect(stage, destination=True) as dst:
                original = dst.original
                deadline = monotonic() + 120

                def progress(code: int, remaining: int, total: int) -> None:
                    if monotonic() > deadline:
                        raise StoreError("backup_timeout")

                src.backup(dst, pages=256, progress=progress)
                migrate(dst, fresh=False, upgrade=False)
                _check(dst)
        dst.verify_path()
        yield
    finally:
        if original is not None:
            current = os.stat(stage.name, dir_fd=parent, follow_symlinks=False)
            if os.path.samestat(original, current):
                os.unlink(stage.name, dir_fd=parent)


def backup(path: Path, target: Path) -> None:
    """Publish only a validated, closed snapshot via an exclusive same-directory link."""
    with connect(path) as src, _directory(target, True) as parent:
        if os.path.lexists(target):
            raise StoreError("destination_exists")
        stage = target.with_name(f".{uuid4().hex}.backup")
        with _staged_backup(src, stage, parent), _directory(target, False) as current:
            if not os.path.samestat(os.fstat(parent), os.fstat(current)):
                raise StoreError("database_replaced")
            try:
                os.link(
                    stage.name,
                    target.name,
                    src_dir_fd=parent,
                    dst_dir_fd=parent,
                    follow_symlinks=False,
                )
            except FileExistsError:
                raise StoreError("destination_exists") from None
