"""Only packaged SQL is executable. The caller owns the migration transaction."""

import hashlib
import sqlite3
from contextlib import closing
from datetime import UTC, datetime
from functools import lru_cache
from importlib.resources import files

APPLICATION = 0x4C534E54
SCRIPTS = ("001.sql", "002.sql")


class StoreError(Exception):
    """Fixed public diagnostics without paths, SQL or row data."""


def now() -> str:
    return datetime.now(UTC).isoformat(timespec="microseconds")


def _apply(db: sqlite3.Connection, script: str) -> None:
    # executescript can commit a pending transaction in legacy sqlite3 mode.
    statement = ""
    for line in script.splitlines(keepends=True):
        statement += line
        if sqlite3.complete_statement(statement):
            db.execute(statement)
            statement = ""
    if statement.strip():
        raise StoreError("incomplete_migration")


def _schema(db: sqlite3.Connection) -> tuple:
    return tuple(
        tuple(row)
        for row in db.execute(
            "SELECT name,sql FROM sqlite_schema WHERE sql IS NOT NULL ORDER BY name LIMIT 64"
        )
    )


@lru_cache(maxsize=3)
def _expected(scripts: tuple[bytes, ...]) -> tuple:
    # Cache only immutable packaged DDL, never a database inspection or case data.
    with closing(sqlite3.connect(":memory:")) as expected:
        expected.execute("PRAGMA foreign_keys=ON")
        for raw in scripts:
            _apply(expected, raw.decode())
        return _schema(expected)


def migrate(db: sqlite3.Connection, *, fresh: bool, upgrade: bool) -> None:
    current = db.execute("PRAGMA user_version").fetchone()[0]
    if not fresh:
        if db.execute("PRAGMA application_id").fetchone()[0] != APPLICATION:
            raise StoreError("foreign_database")
        if not 1 <= current <= len(SCRIPTS):
            raise StoreError("unsupported_schema")
    scripts = [files("logsentinel.storage").joinpath("sql", name).read_bytes() for name in SCRIPTS]
    hashes = [hashlib.sha256(raw).hexdigest() for raw in scripts]
    if _schema(db) != _expected(tuple(scripts[:current])):
        raise StoreError("schema_mismatch")
    if current:
        applied = [
            tuple(row)
            for row in db.execute(
                "SELECT version,checksum FROM migrations ORDER BY version LIMIT 100"
            )
        ]
        if applied != list(enumerate(hashes[:current], 1)):
            raise StoreError("migration_checksum")
    if current < len(scripts) and not upgrade:
        raise StoreError("upgrade_required")
    try:
        if fresh:
            db.execute(f"PRAGMA application_id={APPLICATION}")
        for index in range(current, len(scripts)):
            _apply(db, scripts[index].decode())
            db.execute("INSERT INTO migrations VALUES(?,?,?)", (index + 1, hashes[index], now()))
            db.execute(f"PRAGMA user_version={index + 1}")
    except sqlite3.Error:
        raise StoreError("migration_failed") from None
