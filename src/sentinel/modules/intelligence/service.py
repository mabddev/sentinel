"""Backend service for local Tor relay and IOC dataset matching.

Decouples the Threat Intelligence panel from direct SQL access so matching
can be tested, reused, and executed off the GUI thread.
"""

from __future__ import annotations

import csv
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from sentinel.core.database import get_connection
from sentinel.modules.intelligence.known import KnownAddresses
from sentinel.modules.network.extraction import normalize_ip

MAX_RECORDS_PER_ADDRESS = 1000


@dataclass
class MatchSummary:
    """Counts from a single local intelligence matching pass."""

    ioc_matches: int = 0
    tor_matches: int = 0


def guess_indicator_type(value: str) -> str:
    """Best-effort classification of a locally imported indicator string."""
    if normalize_ip(value):
        return "ip"
    if value.startswith(("http://", "https://")):
        return "url"
    if len(value) in (32, 40, 64, 128) and all(c in "0123456789abcdefABCDEF" for c in value):
        return "hash"
    return "domain"


class IntelligenceService:
    """Import local indicator lists and match them against stored evidence."""

    def __init__(self, db_path: Path):
        self.db_path = Path(db_path)

    # ------------------------------------------------------------------ #
    # Import
    # ------------------------------------------------------------------ #
    def import_tor_file(self, file_path: Path) -> int:
        """Import one IP per line (or CSV first column) into ``tor_relays``."""
        ips: list[str] = []
        for raw_line in file_path.read_text(encoding="utf-8", errors="replace").splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#"):
                continue
            token = line.split(",")[0].strip()
            ip = normalize_ip(token)
            if ip:
                ips.append(ip)

        now = datetime.now(timezone.utc).isoformat()
        with get_connection(self.db_path) as conn:
            conn.execute("BEGIN")
            try:
                cur = conn.execute(
                    """
                    INSERT INTO tor_snapshots (snapshot_date, source, import_time, record_count, status)
                    VALUES (?, ?, ?, ?, 'imported')
                    """,
                    (now[:10], str(file_path.name), now, len(ips)),
                )
                snap_id = cur.lastrowid
                for ip in ips:
                    conn.execute(
                        "INSERT INTO tor_relays (snapshot_id, ip_address, is_exit) VALUES (?, ?, 1)",
                        (snap_id, ip),
                    )
                conn.execute("COMMIT")
            except Exception:
                conn.execute("ROLLBACK")
                raise
        return len(ips)

    def import_ioc_file(self, file_path: Path) -> int:
        """Import CSV (``type,value,confidence,source``) or plain indicator lines."""
        rows: list[tuple[str, str, str, str]] = []
        text = file_path.read_text(encoding="utf-8", errors="replace")
        if file_path.suffix.lower() == ".csv":
            reader = csv.DictReader(text.splitlines())
            if reader.fieldnames and "value" in [f.lower() for f in reader.fieldnames]:
                for rec in reader:
                    norm = {k.lower().strip(): (v or "").strip() for k, v in rec.items() if k}
                    val = norm.get("value", "")
                    if not val:
                        continue
                    itype = norm.get("type") or norm.get("indicator_type") or guess_indicator_type(val)
                    rows.append((itype, val.lower(), norm.get("confidence", "medium"), norm.get("source", file_path.name)))
            else:
                for line in csv.reader(text.splitlines()):
                    if not line or not line[0].strip():
                        continue
                    if len(line) >= 2:
                        rows.append((
                            line[0].strip().lower(),
                            line[1].strip().lower(),
                            line[2].strip() if len(line) > 2 else "medium",
                            file_path.name,
                        ))
                    else:
                        val = line[0].strip()
                        rows.append((guess_indicator_type(val), val.lower(), "medium", file_path.name))
        else:
            for raw in text.splitlines():
                val = raw.strip()
                if not val or val.startswith("#"):
                    continue
                rows.append((guess_indicator_type(val), val.lower(), "medium", file_path.name))

        now = datetime.now(timezone.utc).isoformat()
        with get_connection(self.db_path) as conn:
            conn.execute("BEGIN")
            try:
                cur = conn.execute(
                    """
                    INSERT INTO ioc_datasets (name, source, import_time, indicator_count, status)
                    VALUES (?, ?, ?, ?, 'imported')
                    """,
                    (file_path.stem, file_path.name, now, len(rows)),
                )
                ds_id = cur.lastrowid
                for itype, val, conf, src in rows:
                    conn.execute(
                        """
                        INSERT INTO ioc_indicators (dataset_id, indicator_type, value, confidence, source)
                        VALUES (?, ?, ?, ?, ?)
                        """,
                        (ds_id, itype, val, conf, src),
                    )
                conn.execute("COMMIT")
            except Exception:
                conn.execute("ROLLBACK")
                raise
        return len(rows)

    # ------------------------------------------------------------------ #
    # Matching
    # ------------------------------------------------------------------ #
    def run_local_match(self) -> MatchSummary:
        """Match stored events, conversations, and DNS against IOCs and Tor relays."""
        if not self.db_path.exists():
            return MatchSummary()
        summary = MatchSummary()
        now = datetime.now(timezone.utc).isoformat()
        with get_connection(self.db_path) as conn:
            known = KnownAddresses(self.db_path)
            dom_map = {
                r["value"].lower(): r["id"]
                for r in conn.execute("SELECT id, value FROM ioc_indicators WHERE indicator_type = 'domain'")
            }
            addresses: set[str] = set()
            for table, columns in (("events", ("source_ip", "destination_ip")), ("conversations", ("src_ip", "dst_ip"))):
                for column in columns:
                    addresses.update(r[0] for r in conn.execute(f"SELECT DISTINCT {column} FROM {table} WHERE {column} IS NOT NULL"))
            matched = []  # (address, is Tor, indicator or relay ID, snapshot ID)
            for address in addresses:
                ip = normalize_ip(address)
                if not ip:
                    continue
                row = conn.execute(
                    "SELECT id FROM ioc_indicators WHERE indicator_type = 'ip' AND value = ? LIMIT 1", (ip.lower(),)
                ).fetchone()
                if row or known.lists(ip):
                    matched.append((address, False, row["id"] if row else None, None))
                row = conn.execute("SELECT id, snapshot_id FROM tor_relays WHERE ip_address = ? LIMIT 1", (ip,)).fetchone()
                if row:
                    matched.append((address, True, row["id"], row["snapshot_id"]))

            conn.execute("BEGIN")
            try:
                conn.execute("DELETE FROM ioc_matches")
                conn.execute("DELETE FROM tor_matches")
                for address, is_tor, known_id, snapshot_id in matched:
                    records = conn.execute(
                        """
                        SELECT 'event' AS kind, id, timestamp, source FROM events WHERE source_ip = ? OR destination_ip = ?
                        UNION ALL
                        SELECT 'conversation', id, first_seen, 'pcap' FROM conversations WHERE src_ip = ? OR dst_ip = ?
                        LIMIT ?
                        """,
                        (address, address, address, address, MAX_RECORDS_PER_ADDRESS),
                    ).fetchall()
                    for r in records:
                        details = (address, r["kind"], r["source"] or "", f"{r['kind']}:{r['id']}", r["timestamp"])
                        if is_tor:
                            conn.execute(
                                """
                                INSERT INTO tor_matches (relay_id, snapshot_id, matched_value, match_type, source_file,
                                                         record_reference, timestamp, created_at)
                                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                                """,
                                (known_id, snapshot_id, *details, now),
                            )
                            summary.tor_matches += 1
                        else:
                            conn.execute(
                                """
                                INSERT INTO ioc_matches (indicator_id, matched_value, match_type, source_file, record_reference, timestamp)
                                VALUES (?, ?, ?, ?, ?, ?)
                                """,
                                (known_id, *details),
                            )
                            summary.ioc_matches += 1

                if dom_map:
                    dns_rows = conn.execute("SELECT id, query_name, timestamp FROM dns_queries").fetchall()
                    for dq in dns_rows:
                        qname = (dq["query_name"] or "").lower()
                        if qname in dom_map:
                            conn.execute(
                                """
                                INSERT INTO ioc_matches
                                    (indicator_id, matched_value, match_type, source_file, record_reference, timestamp)
                                VALUES (?, ?, 'dns', 'pcap', ?, ?)
                                """,
                                (dom_map[qname], dq["query_name"], f"dns:{dq['id']}", dq["timestamp"]),
                            )
                            summary.ioc_matches += 1
                conn.execute("COMMIT")
            except Exception:
                conn.execute("ROLLBACK")
                raise
        return summary

    # ------------------------------------------------------------------ #
    # Read-only views
    # ------------------------------------------------------------------ #
    def get_matches(self, limit: int = 2000) -> list[dict[str, Any]]:
        if not self.db_path.exists():
            return []
        with get_connection(self.db_path) as conn:
            rows = conn.execute(
                "SELECT matched_value, match_type, source_file, record_reference, timestamp "
                "FROM ioc_matches ORDER BY id DESC LIMIT ?",
                (limit,),
            ).fetchall()
        return [dict(r) for r in rows]

    def get_tor_matches(self, limit: int = 2000) -> list[dict[str, Any]]:
        if not self.db_path.exists():
            return []
        with get_connection(self.db_path) as conn:
            rows = conn.execute(
                "SELECT matched_value, match_type, source_file, record_reference, timestamp, created_at "
                "FROM tor_matches ORDER BY id DESC LIMIT ?",
                (limit,),
            ).fetchall()
        return [dict(r) for r in rows]

    def get_indicators(self, limit: int = 2000) -> list[dict[str, Any]]:
        if not self.db_path.exists():
            return []
        with get_connection(self.db_path) as conn:
            rows = conn.execute(
                """
                SELECT i.indicator_type, i.value, i.confidence, i.source, d.name AS dataset
                FROM ioc_indicators i
                LEFT JOIN ioc_datasets d ON d.id = i.dataset_id
                ORDER BY i.id DESC LIMIT ?
                """,
                (limit,),
            ).fetchall()
        return [dict(r) for r in rows]

    def get_tor_relays(self, limit: int = 2000) -> list[dict[str, Any]]:
        if not self.db_path.exists():
            return []
        with get_connection(self.db_path) as conn:
            rows = conn.execute(
                """
                SELECT r.ip_address, r.is_exit, r.nickname, s.snapshot_date, s.source
                FROM tor_relays r
                LEFT JOIN tor_snapshots s ON s.id = r.snapshot_id
                ORDER BY r.id DESC LIMIT ?
                """,
                (limit,),
            ).fetchall()
        return [dict(r) for r in rows]
