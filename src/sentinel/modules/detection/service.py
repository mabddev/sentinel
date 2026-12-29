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
from sentinel.modules.detection.log_rules import detect_in_events
from sentinel.modules.detection.network_rules import detect_in_capture
from sentinel.modules.network.pcap_parser import PcapParser, PcapParseResult

log = get_logger(__name__)

STATUSES = ("new", "reviewed", "confirmed", "dismissed")
_SEVERITY_ORDER = "CASE severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 WHEN 'low' THEN 3 ELSE 4 END"


class DetectionService:
    """Shared entry point for automatic and manual scans."""

    def __init__(self, db_path: Path, *, sensitivity: str = "normal", automatic: bool = True):
        self.db_path = Path(db_path)
        self.sensitivity = sensitivity
        self.automatic = automatic  # scan evidence as soon as it is imported

    def scan_logs(self, evidence_id: Optional[int] = None, cancel=None) -> list[Finding]:
        """Scan one imported log file, or all of them, and save the findings."""
        found: list[Finding] = []
        with get_connection(self.db_path) as conn:
            files = conn.execute(
                "SELECT id, file_path, file_hash FROM evidence WHERE ? IS NULL OR id = ?", (evidence_id, evidence_id)
            ).fetchall()
            for evidence in files:
                rows = conn.execute(
                    """
                    SELECT id, timestamp, source, event_type, event_id, source_ip, username,
                           hostname, message, source_specific, line_number
                    FROM events WHERE evidence_id = ? ORDER BY id
                    """,
                    (evidence["id"],),
                )
                findings = detect_in_events(
                    rows, scope=evidence["file_hash"], sensitivity=self.sensitivity, cancel=cancel
                )
                if cancel and cancel():
                    break
                self._save(findings, evidence["file_path"], "SEN-L%", str(evidence["id"]))
                found.extend(findings)
        return found

    def scan_capture(self, result: PcapParseResult, file_path: str, file_hash: str, cancel=None) -> list[Finding]:
        """Scan a parsed capture and save the findings."""
        findings = detect_in_capture(result, scope=file_hash, sensitivity=self.sensitivity, cancel=cancel)
        if not (cancel and cancel()):
            self._save(findings, file_path, "SEN-%", None)
        return findings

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
                result = PcapParser().parse(path, cancel=cancel)
                found.extend(self.scan_capture(result, str(path), capture["file_hash"], cancel=cancel))
        return found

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

    def _save(self, findings: list[Finding], source_file: str, rules: str, evidence_id: Optional[str]) -> None:
        """Replace this file's unreviewed detections, keeping any review status."""
        now = datetime.now(timezone.utc).isoformat()
        with get_connection(self.db_path) as conn:
            conn.execute("BEGIN")
            try:
                conn.execute(
                    "DELETE FROM findings WHERE source_file = ? AND status = 'new' AND detection_rule LIKE ?",
                    (source_file, rules),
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
            conn.execute("UPDATE findings SET status = ? WHERE finding_id = ?", (status, finding_id))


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
