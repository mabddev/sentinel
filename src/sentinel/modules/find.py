"""One search over findings, events, captures, and files."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from sentinel.core.database import get_connection
from sentinel.core.query import event_condition

LIMIT = 25  # results of each kind


def find_everywhere(db_path: Path, text: str) -> list[dict[str, Any]]:
    """Return results as ``kind``, ``title``, ``detail``, and ``target`` (what to open)."""
    text = text.strip()
    if not text:
        return []
    word, found = text.strip('"').lower(), []
    with get_connection(db_path) as conn:
        for r in conn.execute(
            """
            SELECT finding_id, title, severity, timestamp, status FROM findings
            WHERE instr(lower(title || ' ' || coalesce(explanation, '') || ' ' || coalesce(observed_data, '') || ' ' || coalesce(note, '')), ?) > 0
            ORDER BY status = 'dismissed', CASE severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 ELSE 3 END LIMIT ?
            """, (word, LIMIT)):
            found.append({"kind": "Finding", "title": r["title"], "detail": f"{r['severity']}, {_time(r['timestamp'])}", "target": r["finding_id"]})
        for table, label in (("evidence", "Log file"), ("pcap_captures", "Capture")):
            for r in conn.execute(f"SELECT DISTINCT file_path FROM {table} WHERE instr(lower(file_path), ?) > 0 OR file_hash = ? LIMIT ?", (word, word, LIMIT)):
                found.append({"kind": label, "title": Path(r["file_path"]).name, "detail": r["file_path"], "target": r["file_path"]})
        for r in conn.execute(
            """
            SELECT src_ip, dst_ip, protocol, SUM(packet_count) AS packets, MIN(first_seen) AS first, MAX(capture_id) AS capture FROM conversations
            WHERE instr(lower(coalesce(src_ip, '') || ' ' || coalesce(dst_ip, '')), ?) > 0 GROUP BY src_ip, dst_ip, protocol ORDER BY 4 DESC LIMIT ?
            """, (word, LIMIT)):
            found.append({"kind": "Conversation", "title": f"{r['src_ip']} → {r['dst_ip']} ({r['protocol']})",
                          "detail": f"{r['packets']} packets, {_time(r['first'])}", "target": word, "capture": r["capture"]})
        for r in conn.execute(
            "SELECT query_name, COUNT(*) AS n, MIN(timestamp) AS first, MAX(capture_id) AS capture FROM dns_queries WHERE instr(lower(coalesce(query_name, '')), ?) > 0 "
            "GROUP BY query_name ORDER BY n DESC LIMIT ?", (word, LIMIT)):
            found.append({"kind": "DNS name", "title": r["query_name"], "detail": f"asked for {r['n']} time(s), {_time(r['first'])}", "target": word, "capture": r["capture"]})
        condition, values = event_condition(text)
        for r in conn.execute(f"SELECT timestamp, source, message FROM events WHERE {condition} ORDER BY timestamp DESC LIMIT ?", (*values, LIMIT)):
            found.append({"kind": "Event", "title": (r["message"] or "(no message)")[:300], "detail": f"{r['source'] or 'log'}, {_time(r['timestamp'])}", "target": text})
    return found


def _time(value: Any) -> str:
    return str(value or "no time")[:19].replace("T", " ")
