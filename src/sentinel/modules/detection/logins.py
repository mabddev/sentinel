"""Lists who logged in from where, over all imported logs."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Callable, Optional

from sentinel.core.database import get_connection
from sentinel.modules.detection.common import iso
from sentinel.modules.detection.log_rules import login_of

# Only events that can be a login are looked at, which keeps large databases fast.
_QUERY = """
    SELECT e.id, e.timestamp, e.platform, e.source, e.event_type, e.event_id, e.source_ip, e.username, e.hostname, e.message,
           e.source_specific, e.line_number, v.file_path
    FROM events e JOIN evidence v ON v.id = e.evidence_id
    WHERE e.event_id IN ('4624', '4625', '4771', '18456') OR e.event_type = 'authentication'
       OR e.message LIKE '%Failed % for %' OR e.message LIKE '%Accepted % for %'
"""


def login_summary(db_path: Path, cancel: Optional[Callable[[], bool]] = None) -> list[dict[str, Any]]:
    """Return one row per address and user, with the most failed logins first."""
    rows: dict[tuple[str, str], dict[str, Any]] = {}
    with get_connection(db_path) as conn:
        for number, event in enumerate(conn.execute(_QUERY)):
            if cancel and number % 1000 == 0 and cancel():
                break
            found = login_of(dict(event))
            if found is None:
                continue
            succeeded, ip, user, count, time, host = found
            row = rows.setdefault((ip, user.lower()), {
                "ip": ip, "user": user or "(empty)", "failed": 0, "succeeded": 0, "first": None, "last": None, "hosts": set(), "files": set(),
            })
            row["succeeded" if succeeded else "failed"] += count
            if time is not None:
                row["first"] = min(row["first"] or time, time)
                row["last"] = max(row["last"] or time, time)
            row["files"].add(Path(event["file_path"]).name)
            if host:
                row["hosts"].add(host)
    result = sorted(rows.values(), key=lambda r: (-r["failed"], -r["succeeded"]))
    for row in result:
        row["first"], row["last"] = iso(row["first"]), iso(row["last"])
        row["hosts"], row["files"] = ", ".join(sorted(row["hosts"])), ", ".join(sorted(row["files"]))
    return result
