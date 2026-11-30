"""Reading content safely: hashing, and consistent snapshots of live SQLite databases."""
from __future__ import annotations

import hashlib
import os
import shutil
import sqlite3
import urllib.parse

CHUNK = 1 << 20
SQLITE_MAGIC = b"SQLite format 3\x00"


def sqlite_quick_check(path) -> str | None:
    """None when the SQLite file at `path` passes PRAGMA quick_check, else the first error line.
    immutable=1: opened read-only, no journal/WAL lookup, nothing written next to the file."""
    import sqlite3
    from urllib.parse import quote
    try:
        con = sqlite3.connect(f"file:{quote(os.path.abspath(str(path)))}?immutable=1", uri=True, timeout=5)
        try:
            row = con.execute("PRAGMA quick_check").fetchone()
        finally:
            con.close()
    except sqlite3.Error as exc:
        return str(exc) or type(exc).__name__
    if row is None:
        return "quick_check n'a rien répondu"
    return None if row[0] == "ok" else str(row[0])


class SnapshotError(Exception):
    pass


def is_sqlite(path) -> bool:
    """By header magic, not by extension: harnesses use .db, .sqlite, sqlite3, no extension..."""
    try:
        with open(path, "rb") as f:
            return f.read(16) == SQLITE_MAGIC
    except OSError:
        return False


def sha256_file(path) -> tuple[str, int]:
    h = hashlib.sha256()
    n = 0
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(CHUNK), b""):
            h.update(chunk)
            n += len(chunk)
    return h.hexdigest(), n


def snapshot_sqlite(src, dst) -> str:
    """Copy a consistent view of a database that may be open and written to by a running agent.

    Uses SQLite's online backup API: rows committed to the WAL are included, no lock is held on the
    source afterwards, the source file itself is never written. `ro` first (no sidecar created); `rw`
    as a fallback for WAL databases whose -shm does not exist yet (SQLite may create it transiently).
    """
    uri = "file:" + urllib.parse.quote(os.fspath(src), safe="/")
    last = None
    for mode in ("ro", "rw"):
        try:
            src_conn = sqlite3.connect(f"{uri}?mode={mode}", uri=True, timeout=30)
        except sqlite3.Error as exc:
            last = exc
            continue
        try:
            dst_conn = sqlite3.connect(os.fspath(dst))
            try:
                src_conn.backup(dst_conn)
            finally:
                dst_conn.close()
            return "backup"
        except sqlite3.Error as exc:
            last = exc
        finally:
            src_conn.close()
    raise SnapshotError(f"{src}: {last}")


def copy_raw(src, dst) -> int:
    """Last resort when the backup API fails: plain copy (may be mid-write)."""
    return shutil.copyfile(src, dst)
