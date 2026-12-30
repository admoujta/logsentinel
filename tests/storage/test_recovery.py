import sqlite3
from contextlib import closing, contextmanager

import pytest

from logsentinel.investigations.models import Details
from logsentinel.investigations.service import Cases
from logsentinel.storage import connection
from logsentinel.storage.connection import StoreError, backup, connect, status, transaction


def test_policy_and_settings(tmp_path, monkeypatch):
    path = tmp_path / "test?mode=memory#x.db"
    with monkeypatch.context() as patch:
        patch.setattr(sqlite3, "sqlite_version_info", (3, 30, 1))
        with pytest.raises(StoreError, match="unsupported_sqlite"):
            status(path, initialize=True)
    assert not path.exists()
    status(path, initialize=True)
    with connect(path) as db:
        for switch in (
            sqlite3.SQLITE_DBCONFIG_ENABLE_VIEW,
            sqlite3.SQLITE_DBCONFIG_ENABLE_TRIGGER,
            sqlite3.SQLITE_DBCONFIG_TRUSTED_SCHEMA,
        ):
            assert not db.getconfig(switch)
        assert db.getlimit(sqlite3.SQLITE_LIMIT_SQL_LENGTH) == 65536
        assert db.getlimit(sqlite3.SQLITE_LIMIT_ATTACHED) == 0
    monkeypatch.setattr(connection.BoundConnection, "getconfig", lambda *args: False)
    with pytest.raises(StoreError, match="foreign_keys_unavailable"):
        status(path)


def test_backup_snapshot_with_reader_and_reserved_writer(tmp_path):
    path = tmp_path / "source.db"
    status(path, initialize=True)
    case = Cases(path).create(Details(title="original"))
    copy = tmp_path / "copy.backup"
    with (
        connect(path) as reader,
        connect(path) as writer,
        transaction(writer),
        transaction(reader, write=False),
    ):
        assert reader.execute("SELECT count(*) FROM cases").fetchone()[0] == 1
        backup(path, copy)
        writer.execute("UPDATE cases SET title='later'")
        with pytest.raises(StoreError, match="sidecar"):
            backup(path, tmp_path / "busy.db")
    assert Cases(path).show(case.case_id).title == "later"
    assert copy.stat().st_mode & 0o777 == 0o600 and copy.stat().st_nlink == 1
    assert not (tmp_path / "busy.db").exists()
    restored = tmp_path / "restored.db"
    backup(copy, restored)
    assert Cases(restored).show(case.case_id) == case
    assert status(restored) == status(path)


@pytest.mark.parametrize("damage", ["page", "schema", "checksum", "fk"])
def test_refuse_damaged_restore(tmp_path, damage):
    path = tmp_path / "source.db"
    status(path, initialize=True)
    copy = tmp_path / "copy.backup"
    backup(path, copy)
    if damage == "page":
        with copy.open("r+b") as out:
            out.truncate(128)
    else:
        with closing(sqlite3.connect(copy, isolation_level=None)) as db:
            db.execute("PRAGMA foreign_keys=OFF")
            db.execute(
                {
                    "schema": "PRAGMA user_version=999",
                    "checksum": "UPDATE migrations SET checksum=hex(zeroblob(32))",
                    "fk": "INSERT INTO audit(case_id,at,actor,action,outcome) "
                    "VALUES('x','t','a','b','OK')",
                }[damage]
            )
    with pytest.raises(StoreError):
        backup(copy, tmp_path / "restored.db")
    assert sorted(tmp_path.iterdir()) == [copy, path]


@pytest.mark.parametrize("failure", ["interrupt", "stage", "destination", "folder"])
def test_private_backup_publication(tmp_path, monkeypatch, failure):
    p = tmp_path / "source.db"
    status(p, initialize=True)
    folder = tmp_path / "private"
    target = folder / "file.backup"
    snapshot = connection._staged_backup
    check = connection._check

    def interrupted(db):
        check(db)
        if db.path != p:
            assert not target.exists()
            if failure == "interrupt":
                raise KeyboardInterrupt
            if failure == "stage":
                db.path.unlink()
                db.path.write_text("unrelated")

    @contextmanager
    def race(*args):
        with snapshot(*args):
            if failure == "destination":
                target.write_text("unrelated")
            if failure == "folder":
                folder.rename(tmp_path / "old")
                folder.mkdir()
            yield

    monkeypatch.setattr(connection, "_staged_backup", race)
    monkeypatch.setattr(connection, "_check", interrupted)
    with pytest.raises(KeyboardInterrupt if failure == "interrupt" else StoreError):
        backup(p, target)
    assert target.exists() == (failure == "destination")
    copies = list(tmp_path.rglob("*.backup"))
    assert [f.read_text() for f in copies] == (
        ["unrelated"] if failure in ("stage", "destination") else []
    )
    assert status(p)["integrity"] == "ok"


def test_destination_path_protection(tmp_path):
    src = tmp_path / "source.db"
    status(src, initialize=True)
    with pytest.raises(StoreError, match="destination_exists"), connect(src, destination=True):
        pytest.fail("exclusive create overwrote store")
    alias = tmp_path / "alias.backup"
    alias.symlink_to(src)
    with pytest.raises(StoreError, match="destination_exists"):
        backup(src, alias)
    with pytest.raises(StoreError, match="database_suffix"):
        backup(src, tmp_path / "file.jsonl")
    assert status(src)["integrity"] == "ok"
