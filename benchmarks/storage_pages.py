"""Read dbstat on a closed, trusted synthetic store from storage_profile.py."""

import json
import sqlite3
import sys
from contextlib import closing
from pathlib import Path


def layout(path: Path) -> dict:
    with closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True)) as db:
        db.execute("PRAGMA trusted_schema=OFF")
        db.execute("PRAGMA foreign_keys=ON")
        db.execute("PRAGMA query_only=ON")
        db.setconfig(sqlite3.SQLITE_DBCONFIG_DEFENSIVE, True)
        db.setconfig(sqlite3.SQLITE_DBCONFIG_ENABLE_LOAD_EXTENSION, False)
        return dict(
            reader=sqlite3.sqlite_version,
            page_size=db.execute("PRAGMA page_size").fetchone()[0],
            pages=db.execute("PRAGMA page_count").fetchone()[0],
            free=db.execute("PRAGMA freelist_count").fetchone()[0],
            objects=list(
                db.execute(
                    "SELECT name,sum(pgsize),sum(payload),sum(unused),sum(pagetype='overflow') "
                    "FROM dbstat GROUP BY name ORDER BY name"
                )
            ),
        )


if __name__ == "__main__":
    print(json.dumps(layout(Path(sys.argv[1]))))
