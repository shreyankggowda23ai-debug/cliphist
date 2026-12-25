"""Local SQLite history store (stdlib ``sqlite3`` only)."""

from __future__ import annotations

import hashlib
import os
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

SCHEMA_VERSION = 1

_SCHEMA = """
CREATE TABLE IF NOT EXISTS entries (
    hash TEXT PRIMARY KEY,
    content TEXT NOT NULL,
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL,
    times_seen INTEGER NOT NULL DEFAULT 1
);
CREATE INDEX IF NOT EXISTS idx_entries_last_seen ON entries(last_seen);
CREATE INDEX IF NOT EXISTS idx_entries_first_seen ON entries(first_seen);
"""


def now_iso() -> str:
    """Current UTC time as an ISO-8601 string ending in ``Z``."""
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def hash_content(content: str) -> str:
    return hashlib.sha256(content.encode("utf-8")).hexdigest()


def default_db_path() -> Path:
    """``$CLIPHIST_DB`` if set, else ``~/.cliphist/cliphist.db`` (100% local)."""
    env = os.environ.get("CLIPHIST_DB")
    if env:
        return Path(env).expanduser()
    return Path.home() / ".cliphist" / "cliphist.db"


def connect(db_path: str | Path) -> sqlite3.Connection:
    """Open (creating if needed) the history DB and apply create-if-not-exists schema."""
    path = Path(db_path).expanduser()
    if str(path) != ":memory:":
        path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(path))
    conn.row_factory = sqlite3.Row
    version = conn.execute("PRAGMA user_version").fetchone()[0]
    if version and version > SCHEMA_VERSION:
        conn.close()
        raise ValueError(
            f"database schema version {version} is newer than supported {SCHEMA_VERSION}; "
            "refusing to modify it"
        )
    conn.executescript(_SCHEMA)
    if not version:
        conn.execute(f"PRAGMA user_version = {SCHEMA_VERSION}")
    conn.commit()
    return conn


def insert_entry(conn: sqlite3.Connection, content: str, when: str | None = None) -> bool:
    """Insert one normalized entry. Returns True if new, False if duplicate."""
    ts = when or now_iso()
    digest = hash_content(content)
    cur = conn.execute("SELECT 1 FROM entries WHERE hash = ?", (digest,))
    if cur.fetchone() is not None:
        conn.execute(
            "UPDATE entries SET last_seen = ?, times_seen = times_seen + 1 WHERE hash = ?",
            (ts, digest),
        )
        return False
    conn.execute(
        "INSERT INTO entries (hash, content, first_seen, last_seen, times_seen) VALUES (?, ?, ?, ?, 1)",
        (digest, content, ts, ts),
    )
    return True


def fetch_all(db_path: str | Path, last: int | None = None) -> list[dict]:
    """All rows (as dicts), oldest first; ``last`` keeps the most recent N."""
    conn = connect(db_path)
    try:
        if last is not None:
            if last <= 0:
                return []
            rows = conn.execute(
                "SELECT hash, content, first_seen, last_seen, times_seen FROM entries "
                "ORDER BY last_seen DESC, first_seen DESC, hash ASC LIMIT ?",
                (last,),
            ).fetchall()
            return [dict(r) for r in reversed(rows)]
        rows = conn.execute(
            "SELECT hash, content, first_seen, last_seen, times_seen FROM entries "
            "ORDER BY first_seen ASC, hash ASC"
        ).fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()


def read_db_snapshot(db_path: str | Path) -> dict[str, str]:
    """Map hash -> content for every entry in an existing DB file."""
    path = Path(db_path).expanduser()
    if not path.is_file():
        raise FileNotFoundError(f"database not found: {path}")
    conn = sqlite3.connect(f"file:{path.as_posix()}?mode=ro", uri=True)
    conn.row_factory = sqlite3.Row
    try:
        tables = {
            r[0]
            for r in conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table'"
            ).fetchall()
        }
        if "entries" not in tables:
            raise ValueError(f"not a cliphist database (no 'entries' table): {path}")
        rows = conn.execute("SELECT hash, content FROM entries").fetchall()
        return {r["hash"]: r["content"] for r in rows}
    finally:
        conn.close()
