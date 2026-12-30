"""Runs detection rules over stored evidence and saves the findings."""

from __future__ import annotations

import json
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Optional

from sentinel.core.database import get_connection
from sentinel.core.parser_registry import sha256_file
from sentinel.core.logging import get_logger
from sentinel.models.finding import Finding
from sentinel.modules import evidence
from sentinel.modules.detection.intel_rules import detect_known_addresses
from sentinel.modules.detection.log_rules import detect_in_events
from sentinel.modules.detection.network_rules import NetworkDetector, detect_in_capture
from sentinel.modules.detection.rulebook import RuleBook, RuleSet
from sentinel.modules.intelligence.known import KnownAddresses
from sentinel.modules.network.pcap_parser import PcapParser, PcapParseResult

log = get_logger(__name__)

STATUSES = ("new", "reviewed", "confirmed", "dismissed")
EVENT_QUERY = """
    SELECT id, timestamp, platform, source, event_type, event_id, source_ip, destination_ip, username,
           hostname, message, source_specific, line_number
    FROM events WHERE evidence_id = ? AND id > ?
"""
_SEVERITY_ORDER = "CASE severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 WHEN 'low' THEN 3 ELSE 4 END"


class DetectionService:
    """Shared entry point for automatic and manual scans."""

    def __init__(self, db_path: Path, *, sensitivity: str = "normal", automatic: bool = True):
        self.db_path = Path(db_path)
        self.sensitivity = sensitivity
        self.automatic = automatic  # scan evidence as soon as it is imported
        self._rules: Optional[RuleSet] = None
        self._rules_from: Optional[Path] = None

    @property
    def rulebook(self) -> RuleBook:
        return RuleBook(self.db_path)

    def rules(self) -> RuleSet:
        """Return the user's rules and exceptions, compiled once."""
        if self._rules is None or self._rules_from != self.db_path:
            self._rules_from, self._rules = self.db_path, self.rulebook.load()
        return self._rules

    def rules_changed(self) -> None:
        """Read the rules again before the next scan."""
        self._rules = None

    def scan_logs(self, evidence_id: Optional[int] = None, cancel=None) -> list[Finding]:
        """Scan one imported log file, or all of them, and save the findings."""
        found: list[Finding] = []
        with get_connection(self.db_path) as conn:
            files = conn.execute(
                "SELECT id, file_path, file_hash FROM evidence WHERE ? IS NULL OR id = ?", (evidence_id, evidence_id)
            ).fetchall()
            for file in files:
                rows = conn.execute(f"{EVENT_QUERY} ORDER BY id", (file["id"], 0))
                findings = detect_in_events(
                    rows, scope=file["file_hash"], sensitivity=self.sensitivity, cancel=cancel, rules=self.rules()
                )
                if cancel and cancel():
                    break
                findings += self.check_log_addresses(conn, file["id"], file["file_hash"])
                self._save(findings, file["file_path"], str(file["id"]))
                found.extend(findings)
        return found

    def new_detector(self) -> NetworkDetector:
        """Return a detector to feed packets to while a capture is read."""
        return NetworkDetector(self.sensitivity)

    def scan_capture(
        self, result: PcapParseResult, file_path: str, file_hash: str, cancel=None, detector: Optional[NetworkDetector] = None
    ) -> list[Finding]:
        """Save the findings for a capture.

        Without a ``detector`` that saw every packet, the packets kept in
        ``result`` are scanned.
        """
        if detector is not None:
            findings = detector.finish(result, scope=file_hash)
        else:
            findings = detect_in_capture(result, scope=file_hash, sensitivity=self.sensitivity, cancel=cancel)
        findings = self.rules().keep(findings) + self._known_addresses(_capture_contacts(result), file_hash)
        if not (cancel and cancel()):
            self._save(findings, file_path, None)
        return findings

    def _known_addresses(self, contacts: list[tuple], scope: str) -> list[Finding]:
        """Report Tor relays and addresses from threat lists."""
        return self.rules().keep(detect_known_addresses(KnownAddresses(self.db_path), contacts, scope))

    def check_log_addresses(self, conn, evidence_id: int, scope: str) -> list[Finding]:
        """Check the addresses of one log against Tor and the threat lists."""
        return self._known_addresses(self._log_contacts(conn, evidence_id), scope)

    @staticmethod
    def _log_contacts(conn, evidence_id: int) -> list[tuple]:
        """Return each address in a log with how often and when it first appears."""
        return [
            (r["ip"], incoming, r["n"], r["first"], f"line:{r['line']}" if r["line"] is not None else f"event:{r['row']}")
            for column, incoming in (("source_ip", True), ("destination_ip", False))
            for r in conn.execute(
                f"""
                SELECT {column} AS ip, COUNT(*) AS n, MIN(timestamp) AS first, MIN(line_number) AS line, MIN(id) AS row
                FROM events WHERE evidence_id = ? AND {column} IS NOT NULL GROUP BY {column}
                """,
                (evidence_id,),
            )
        ]

    def scan_known_addresses(self, cancel=None) -> list[Finding]:
        """Check stored evidence against the threat lists again, after an update."""
        found: list[Finding] = []
        now = datetime.now(timezone.utc).isoformat()
        with get_connection(self.db_path) as conn:
            sources = [
                (r["file_path"], str(r["id"]), self.check_log_addresses(conn, r["id"], r["file_hash"]))
                for r in conn.execute("SELECT id, file_path, file_hash FROM evidence").fetchall()
            ]
            for r in conn.execute("SELECT MAX(id) AS id, file_path, file_hash FROM pcap_captures GROUP BY file_hash").fetchall():
                talks = conn.execute("SELECT * FROM conversations WHERE capture_id = ?", (r["id"],)).fetchall()
                sources.append((r["file_path"], None, self._known_addresses(_conversation_contacts(talks), r["file_hash"])))
            conn.execute("BEGIN IMMEDIATE")
            conn.execute("DELETE FROM findings WHERE status = 'new' AND note = '' AND detection_rule LIKE 'SEN-I%'")
            for path, evidence_id, findings in sources:
                for finding in findings:
                    finding.source_file = path
                    finding.related_evidence_ids = [evidence_id] if evidence_id else []
                    save_finding(conn, finding, now)
                found += findings
            conn.execute("COMMIT")
        return found

    def known_hashes(self) -> set[str]:
        """Return the SHA-256 of every imported log file."""
        with get_connection(self.db_path) as conn:
            return {row["file_hash"] for row in conn.execute("SELECT file_hash FROM evidence")}

    def scan_all(self, cancel=None) -> list[Finding]:
        """Scan all imported logs again, and captures whose file is unchanged."""
        found = self.scan_logs(cancel=cancel)
        with get_connection(self.db_path) as conn:
            captures = conn.execute("SELECT DISTINCT file_path, file_hash FROM pcap_captures").fetchall()
        for capture in captures:
            path = Path(capture["file_path"])
            if cancel and cancel():
                break
            if path.is_file() and sha256_file(path) == capture["file_hash"]:
                detector = self.new_detector()
                result = PcapParser().parse(path, cancel=cancel, on_packet=detector.add_packet, keep_packets=0)
                found.extend(self.scan_capture(result, str(path), capture["file_hash"], cancel=cancel, detector=detector))
        return found

    def remove_evidence(self, evidence_id: int) -> None:
        """Forget one imported log with its events and findings.  The file itself is not touched."""
        with get_connection(self.db_path) as conn:
            conn.execute("BEGIN")
            file = conn.execute("SELECT file_path, file_hash FROM evidence WHERE id = ?", (evidence_id,)).fetchone()
            if file:
                evidence.record(conn, "File removed", f"{file['file_path']} (SHA-256 {file['file_hash']})")
            conn.execute("DELETE FROM findings WHERE related_evidence_ids = ?", (json.dumps([str(evidence_id)]),))
            conn.execute("DELETE FROM events WHERE evidence_id = ?", (evidence_id,))
            conn.execute("DELETE FROM evidence WHERE id = ?", (evidence_id,))
            conn.execute("COMMIT")

    def remove_evidence_under(self, directory: Path) -> int:
        """Forget all evidence and findings from files in ``directory``.

        Used to clear demo data.  Returns the number of files forgotten.
        """
        prefix = str(directory) + os.sep
        match = "substr(file_path, 1, ?) = ?"
        args = (len(prefix), prefix)
        with get_connection(self.db_path) as conn:
            conn.execute("BEGIN")
            try:
                conn.execute(f"DELETE FROM events WHERE evidence_id IN (SELECT id FROM evidence WHERE {match})", args)
                for table in ("conversations", "dns_queries"):
                    conn.execute(f"DELETE FROM {table} WHERE capture_id IN (SELECT id FROM pcap_captures WHERE {match})", args)
                removed = conn.execute(f"DELETE FROM evidence WHERE {match}", args).rowcount
                removed += conn.execute(f"DELETE FROM pcap_captures WHERE {match}", args).rowcount
                conn.execute("DELETE FROM findings WHERE substr(source_file, 1, ?) = ?", args)
                conn.execute("COMMIT")
            except Exception:
                conn.execute("ROLLBACK")
                raise
        return removed

    def _save(self, findings: list[Finding], source_file: str, evidence_id: Optional[str]) -> None:
        """Replace this file's unreviewed detections, keeping any review status."""
        now = datetime.now(timezone.utc).isoformat()
        with get_connection(self.db_path) as conn:
            conn.execute("BEGIN")
            try:
                conn.execute(
                    "DELETE FROM findings WHERE source_file = ? AND status = 'new' AND note = '' AND detection_rule LIKE 'SEN-%'",
                    (source_file,),
                )
                for f in findings:
                    f.source_file = source_file
                    f.related_evidence_ids = [evidence_id] if evidence_id else []
                    save_finding(conn, f, now)
                conn.execute("COMMIT")
            except Exception:
                conn.execute("ROLLBACK")
                raise

    def list_findings(self, *, detections_only: bool = True, limit: int = 5000) -> list[dict[str, Any]]:
        """Return stored findings, most severe first."""
        where = "WHERE detection_rule LIKE 'SEN-%'" if detections_only else ""
        with get_connection(self.db_path) as conn:
            rows = conn.execute(
                f"SELECT * FROM findings {where} ORDER BY {_SEVERITY_ORDER}, timestamp DESC LIMIT ?", (limit,)
            ).fetchall()
        result = []
        for row in rows:
            item = dict(row)
            try:
                item["observed_data"] = json.loads(item["observed_data"] or "{}")
            except ValueError:
                item["observed_data"] = {}
            result.append(item)
        return result

    def set_status(self, finding_id: str, status: str) -> None:
        """Record the analyst's decision about a finding."""
        if status not in STATUSES:
            raise ValueError(f"Unknown status: {status}")
        with get_connection(self.db_path) as conn:
            conn.execute("BEGIN IMMEDIATE")
            conn.execute("UPDATE findings SET status = ? WHERE finding_id = ?", (status, finding_id))
            evidence.record(conn, "Finding reviewed", f"{_title(conn, finding_id)}: {status}")
            conn.execute("COMMIT")

    def set_note(self, finding_id: str, note: str) -> None:
        """Keep the analyst's own words about a finding."""
        with get_connection(self.db_path) as conn:
            conn.execute("BEGIN IMMEDIATE")
            conn.execute("UPDATE findings SET note = ? WHERE finding_id = ?", (note.strip()[:5000], finding_id))
            evidence.record(conn, "Note changed", f"{_title(conn, finding_id)}: {note.strip()[:300]}")
            conn.execute("COMMIT")


def _title(conn, finding_id: str) -> str:
    row = conn.execute("SELECT title FROM findings WHERE finding_id = ?", (finding_id,)).fetchone()
    return row["title"] if row else finding_id


def _conversation_contacts(talks) -> list[tuple]:
    """Return the outside addresses in conversations.

    A capture does not store who started a conversation, so the side with the
    lower port, usually the server, counts as the one that was contacted.
    """
    contacts = []
    for talk in talks:
        sides = [(talk["src_ip"], talk["src_port"]), (talk["dst_ip"], talk["dst_port"])]
        for (ip, port), (_other, other_port) in (sides, sides[::-1]):
            incoming = (port or 0) > (other_port or 0)
            contacts.append((ip, incoming, talk["packet_count"], talk["first_seen"], None))
    return contacts


def _capture_contacts(result: PcapParseResult) -> list[tuple]:
    return _conversation_contacts(result.conversations.values())


def scan_note(service: Optional[DetectionService], scan: Callable[[DetectionService], list[Finding]]) -> str:
    """Run an automatic scan and describe the outcome in one sentence.

    A failed scan is reported but does not undo the import that came first.
    """
    if service is None or not service.automatic:
        return ""
    try:
        count = len(scan(service))
    except Exception:
        log.exception("Automatic detection failed")
        return " The scan for suspicious activity failed; see the application log."
    return f" {count} finding(s) on the Detections page." if count else " No suspicious activity found."


def save_finding(conn, finding: Finding, created_at: str) -> None:
    """Insert a finding, or refresh it while keeping its review status."""
    conn.execute(
        """
        INSERT INTO findings
            (finding_id, category, severity, confidence, title, explanation, observed_data, interpretation,
             related_event_ids, related_evidence_ids, source_file, record_reference, detection_rule,
             rule_version, timestamp, status, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(finding_id) DO UPDATE SET
            severity = excluded.severity, confidence = excluded.confidence, title = excluded.title,
            explanation = excluded.explanation, observed_data = excluded.observed_data,
            related_event_ids = excluded.related_event_ids, related_evidence_ids = excluded.related_evidence_ids,
            source_file = excluded.source_file, timestamp = excluded.timestamp
        """,
        (
            finding.finding_id, finding.category, finding.severity, finding.confidence, finding.title,
            finding.explanation, json.dumps(finding.observed_data, default=str), finding.interpretation,
            json.dumps(finding.related_event_ids), json.dumps(finding.related_evidence_ids), finding.source_file,
            finding.record_reference, finding.detection_rule, finding.rule_version, finding.timestamp,
            finding.status, created_at,
        ),
    )
