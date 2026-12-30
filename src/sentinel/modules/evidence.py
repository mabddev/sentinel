"""Shows that evidence is unchanged, and keeps a record of what was done with it.

Each entry of the record contains the hash of the one before, so an entry that
is changed or removed later breaks the chain.  Someone who can write to the
database could rebuild the whole chain, so keep an exported report as well.
"""

from __future__ import annotations

import hashlib
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable, Optional

from sentinel.core.database import get_connection
from sentinel.core.parser_registry import sha256_file

UNCHANGED, CHANGED, MISSING, LIVE = "Unchanged", "Changed since it was opened", "File not found", "Recorded live"


def _digest(previous: str, at: str, action: str, detail: str) -> str:
    return hashlib.sha256("\x1f".join((previous, at, action, detail)).encode("utf-8", "replace")).hexdigest()


def record(conn, action: str, detail: str) -> None:
    """Add an entry to the activity record.  Joins the caller's transaction, if there is one."""
    own = not conn.in_transaction
    if own:
        conn.execute("BEGIN IMMEDIATE")
    last = conn.execute("SELECT hash FROM activity ORDER BY id DESC LIMIT 1").fetchone()
    previous, at = last["hash"] if last else "", datetime.now(timezone.utc).isoformat(timespec="seconds")
    conn.execute("INSERT INTO activity (at, action, detail, hash) VALUES (?, ?, ?, ?)", (at, action, detail, _digest(previous, at, action, detail)))
    if own:
        conn.execute("COMMIT")


def activity(conn, limit: int = 1000) -> list[dict]:
    """Return the newest entries first."""
    return [dict(r) for r in conn.execute("SELECT id, at, action, detail FROM activity ORDER BY id DESC LIMIT ?", (limit,))]


def broken_entry(conn) -> Optional[int]:
    """Return the number of the first entry that does not fit the chain, or None if all do."""
    previous, expected = "", 1
    for row in conn.execute("SELECT * FROM activity ORDER BY id"):
        if row["id"] != expected or row["hash"] != _digest(previous, row["at"], row["action"], row["detail"]):
            return expected
        previous, expected = row["hash"], expected + 1
    stored = conn.execute("SELECT seq FROM sqlite_sequence WHERE name = 'activity'").fetchone()
    return expected if stored and stored["seq"] >= expected else None  # the newest entries were removed


def evidence_files(conn) -> list[dict]:
    """Return every opened log and capture with its SHA-256."""
    return [
        dict(r) for r in conn.execute(
            """
            SELECT file_path, file_hash, import_time AS opened, record_count AS records, 'log' AS kind FROM evidence
            UNION ALL
            SELECT file_path, file_hash, MIN(import_time), MAX(packet_count), 'capture' FROM pcap_captures GROUP BY file_path, file_hash
            ORDER BY 3 DESC
            """
        )
    ]


def verify(db_path: Path, cancel: Optional[Callable[[], bool]] = None) -> list[dict]:
    """Calculate the SHA-256 of every file again and compare."""
    with get_connection(db_path) as conn:
        files = evidence_files(conn)
    for file in files:
        if cancel and cancel():
            return files
        path = Path(file["file_path"])
        if file["file_hash"].startswith("live:"):
            file["state"] = LIVE
            continue
        try:
            file["state"] = UNCHANGED if sha256_file(path) == file["file_hash"] else CHANGED
        except FileNotFoundError:
            file["state"] = MISSING
        except OSError as exc:
            file["state"] = f"Cannot be read: {exc.strerror or exc}"
    with get_connection(db_path) as conn:
        bad = [Path(f["file_path"]).name for f in files if f["state"] not in (UNCHANGED, LIVE)]
        record(conn, "Evidence verified", f"{len(files)} file(s); " + (f"problems with {', '.join(bad[:10])}" if bad else "no changes found"))
    return files
