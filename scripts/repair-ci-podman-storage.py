#!/usr/bin/env python3
"""Repair the known empty Podman SQLite graph-driver field on hosted CI only.

The Ubuntu runner can have an initialized SQLite database whose GraphDriver is
empty before the supported overlay default is explicitly configured. This is
the narrowly scoped workaround described in Podman issue #21683 and used by
the Universal Blue bootc-image-builder action. It is not a storage migration.
"""
import os
from pathlib import Path
import sqlite3
import stat
import sys

DATABASE = Path("/var/lib/containers/storage/db.sql")


def repair(database: Path) -> int:
    try:
        info = database.lstat()
    except FileNotFoundError:
        # Podman will initialize a fresh store normally.
        return 0
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
        raise ValueError("refusing a nonregular or multiply-linked storage database")
    # Open only an existing DB, never create a new file to mask a schema error.
    connection = sqlite3.connect(database.resolve().as_uri() + "?mode=rw", uri=True, timeout=5)
    try:
        connection.execute("BEGIN IMMEDIATE")
        rows = connection.execute("SELECT GraphDriver FROM DBConfig").fetchall()
        if len(rows) > 1 or any(row[0] not in ("", "overlay") for row in rows):
            raise ValueError("unexpected storage database configuration; refusing migration")
        changed = connection.execute(
            "UPDATE DBConfig SET GraphDriver = ? WHERE GraphDriver = ?",
            ("overlay", ""),
        ).rowcount
        if changed != (1 if rows == [("",)] else 0):
            raise ValueError("unexpected number of changed graph-driver records")
        connection.commit()
        return changed
    except Exception:
        connection.rollback()
        raise
    finally:
        connection.close()


def main() -> int:
    if (os.environ.get("GITHUB_ACTIONS") != "true" or
            os.environ.get("RUNNER_ENVIRONMENT") != "github-hosted" or os.geteuid() != 0):
        print("Refusing to repair storage outside a root process on GitHub-hosted CI.", file=sys.stderr)
        return 1
    try:
        count = repair(DATABASE)
    except (OSError, sqlite3.Error, ValueError) as error:
        print(f"Podman storage compatibility check failed: {error}", file=sys.stderr)
        return 1
    print(f"Podman graph-driver compatibility check: {count} empty record(s) repaired.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
