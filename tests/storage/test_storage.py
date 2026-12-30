import sqlite3
from contextlib import closing

import pytest

from logsentinel.storage import connection, migrations
from logsentinel.storage.connection import StoreError, backup, connect, status, transaction


def test_schema_and_connection(tmp_path):
    path = tmp_path / "private" / "test?#.db"
    with pytest.raises(StoreError):
        status(path)
    assert status(path, initialize=True) == status(path, initialize=True) == status(path)
    assert path.stat().st_mode & 0o777 == 0o600
    with connect(path) as db:
        assert db.getconfig(sqlite3.SQLITE_DBCONFIG_DEFENSIVE)
        assert not db.getconfig(sqlite3.SQLITE_DBCONFIG_ENABLE_LOAD_EXTENSION)
        for key, value in [
            ("foreign_keys", 1),
            ("trusted_schema", 0),
            ("synchronous", 2),
            ("journal_mode", "delete"),
            ("busy_timeout", 1500),
        ]:
            assert db.execute("PRAGMA " + key).fetchone()[0] == value
        with pytest.raises(sqlite3.IntegrityError), transaction(db):
            db.execute(
                "INSERT INTO audit(case_id,at,actor,action,outcome) VALUES('x','t','a','b','OK')"
            )
        with pytest.raises(sqlite3.IntegrityError), transaction(db):
            db.execute("INSERT INTO events VALUES('x','y',1,'t','a','success',NULL,NULL,NULL)")
        assert not db.in_transaction


def test_upgrade_and_rollback(tmp_path, monkeypatch):
    path = tmp_path / "case.db"
    with monkeypatch.context() as patch:
        patch.setattr(migrations, "SCRIPTS", ("001.sql",))
        status(path, initialize=True)
    with pytest.raises(StoreError, match="upgrade_required"):
        status(path)
    with monkeypatch.context() as patch:
        patch.setattr(migrations, "SCRIPTS", ("001.sql", "002.sql", "002.sql"))
        with pytest.raises(StoreError, match="migration_failed"):
            status(path, initialize=True)
    with closing(sqlite3.connect(path)) as db:
        assert db.execute("PRAGMA user_version").fetchone()[0] == 1
        assert not db.execute("SELECT 1 FROM sqlite_schema WHERE name='case_date'").fetchone()
        with pytest.raises(StoreError, match="incomplete_migration"):
            migrations._apply(db, "CREATE TABLE broken (")
    assert status(path, initialize=True)["schema"] == 2


@pytest.mark.parametrize(
    ("sql", "error"),
    [
        ("PRAGMA user_version=100", "unsupported_schema"),
        ("UPDATE migrations SET checksum=lower(hex(zeroblob(32)))", "migration_checksum"),
        ("DROP INDEX case_date", "schema_mismatch"),
        ("PRAGMA application_id=0", "foreign_database"),
        (
            "INSERT INTO audit(case_id,at,actor,action,outcome) VALUES('x','t','a','b','OK')",
            "integrity_failed",
        ),
        ("PRAGMA journal_mode=WAL", "unsupported_journal"),
    ],
)
def test_database_damage(tmp_path, sql, error):
    p = tmp_path / "case.db"
    status(p, initialize=True)
    with closing(sqlite3.connect(p, isolation_level=None)) as db:
        db.execute("PRAGMA foreign_keys=OFF")
        db.execute(sql)
    with pytest.raises(StoreError, match=error):
        status(p)


def test_file_guards(tmp_path):
    p = tmp_path / "private.db"
    p.write_bytes(b"private")
    p.chmod(0o600)
    link = tmp_path / "alias.db"
    link.symlink_to(p)
    folder = tmp_path / "alias"
    folder.symlink_to(tmp_path, target_is_directory=True)
    for path in (p, link, folder / "private.db", tmp_path / ".." / "x.db", tmp_path / "x.log"):
        with pytest.raises(StoreError):
            status(path, initialize=True)
    assert p.read_bytes() == b"private"
    other = tmp_path / "another.db"
    other.hardlink_to(p)
    with pytest.raises(StoreError, match="unsafe_database"):
        status(p)
    outside = tmp_path / "shared"
    outside.mkdir()
    outside.chmod(0o777)
    with pytest.raises(StoreError, match="unsafe_directory"):
        status(outside / "x.db", initialize=True)
    side = tmp_path / "store.db-journal"
    side.symlink_to(p)
    with pytest.raises(StoreError, match="sidecar"):
        status(tmp_path / "store.db", initialize=True)
    assert p.read_bytes() == b"private"


def test_backup_and_interruption(tmp_path, monkeypatch):
    p = tmp_path / "case.db"
    target = tmp_path / "copy.backup"
    status(p, initialize=True)
    with connect(p) as db, pytest.raises(KeyboardInterrupt), transaction(db):
        db.execute("DELETE FROM migrations")
        assert (tmp_path / "case.db-journal").stat().st_mode & 0o077 == 0
        raise KeyboardInterrupt
    backup(p, target)
    assert status(target) == status(p)
    with pytest.raises(StoreError, match="destination_exists"):
        backup(p, target)
    with pytest.raises(StoreError, match="database_replaced"), connect(p):
        target.replace(p)
    ticks = iter([0, 121])
    monkeypatch.setattr(connection, "monotonic", lambda: next(ticks))
    with pytest.raises(StoreError, match="timeout"):
        backup(p, target)


def test_writer_lock(tmp_path):
    p = tmp_path / "case.db"
    status(p, initialize=True)
    with connect(p) as first, connect(p) as reader, transaction(first):
        first.execute("DELETE FROM migrations")
        assert reader.execute("SELECT count(*) FROM migrations").fetchone()[0] == 2
        with pytest.raises(StoreError, match="sidecar"):
            status(p)
        first.rollback()
        first.execute("BEGIN IMMEDIATE")
        with (
            pytest.raises(StoreError, match="database_locked"),
            connect(p) as writer,
            transaction(writer),
        ):
            pytest.fail("a second writer obtained a lock")


def test_replacement_before_commit_rolls_back_original(tmp_path):
    p = tmp_path / "case.db"
    original = tmp_path / "old.db"
    status(p, initialize=True)
    with pytest.raises(StoreError, match="database_replaced"), connect(p) as db, transaction(db):
        db.execute("DELETE FROM migrations")
        p.rename(original)
        p.write_bytes(b"unrelated")
    assert status(original)["integrity"] == "ok"
    assert p.read_bytes() == b"unrelated"
