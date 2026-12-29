"""Connects the web page to SENTINEL.  Runs in the browser, inside a worker."""

from __future__ import annotations

import csv
import io
import json
from pathlib import Path

from sentinel.core.database import get_connection, init_database
from sentinel.core.parser_registry import sha256_file
from sentinel.modules.correlation.report_data import load_findings, report_data, story_data
from sentinel.modules.correlation.reports import ReportExporter
from sentinel.modules.correlation.story import build_stories
from sentinel.modules.detection import DetectionService
from sentinel.modules.detection.demo import write_demo_evidence
from sentinel.modules.intelligence.text import find_indicators
from sentinel.modules.logs.importer import LogImporter
from sentinel.modules.logs.preset import build_default_registry
from sentinel.modules.network.pcap_parser import PcapParser

WORK = Path("/work")
PAGE = 200
MAX_ROWS = 2000


class Engine:
    def __init__(self, report_progress):
        self._report_progress = report_progress
        self._ticks = 0
        self._files: list[dict] = []
        self._captures: list[dict] = []
        self._db = WORK / "sentinel.db"
        init_database(self._db)
        self._detection = DetectionService(self._db)

    def _tick(self, _packet=None) -> bool:
        """Called for each record that is read; tells the page now and then."""
        self._ticks += 1
        if self._ticks % 500 == 0:
            self._report_progress(self._ticks)
        return False

    # ------------------------------------------------------------------ #
    # Opening files
    # ------------------------------------------------------------------ #
    def open(self, path: str) -> dict:
        file, self._ticks = Path(path), 0
        with file.open("rb") as f:
            is_capture = PcapParser().detect(file, f.read(16)) > 0
        digest = sha256_file(file)
        if any(f["sha256"] == digest for f in self._files):
            return {"name": file.name, "repeated": True, "findings": 0}
        entry = {"name": file.name, "size": file.stat().st_size, "sha256": digest}
        if is_capture:
            entry |= self._open_capture(file, digest)
        else:
            evidence = LogImporter(build_default_registry(), self._db).import_file(file, cancel=self._tick)
            self._report_progress(-1)
            entry |= {"kind": "log", "id": evidence.id, "records": evidence.record_count, "notes": evidence.diagnostics[:3]}
            entry["findings"] = len(self._detection.scan_logs(evidence.id))
        self._files.append(entry)
        return entry

    def _open_capture(self, file: Path, digest: str) -> dict:
        detector = self._detection.new_detector()

        def look(packet) -> None:
            detector.add_packet(packet)
            self._tick()

        result = PcapParser().parse(file, on_packet=look, keep_packets=0)
        self._report_progress(-1)
        found = self._detection.scan_capture(result, str(file), digest, detector=detector)
        talks = sorted(result.conversations.values(), key=lambda c: -(c.get("byte_count") or 0))[:MAX_ROWS]
        names = [
            [w.get("timestamp"), w.get("kind"), w.get("src_ip"), w.get("dst_ip"), w.get("host"), w.get("request")]
            for w in result.http_requests[:MAX_ROWS]
        ] + [
            [q.get("timestamp"), "DNS", q.get("src_ip"), q.get("dst_ip"), q.get("query_name"), q.get("query_type")]
            for q in result.dns_queries[:MAX_ROWS]
        ]
        self._captures.append(
            {
                "name": file.name,
                "talks": [
                    [c.get("src_ip"), c.get("src_port"), c.get("dst_ip"), c.get("dst_port"), c.get("protocol"),
                     c.get("packet_count"), c.get("byte_count"), c.get("first_seen")]
                    for c in talks
                ],
                "names": sorted(names, key=lambda row: row[0] or ""),
            }
        )
        return {"kind": "capture", "records": result.packet_count, "notes": result.diagnostics[:3], "findings": len(found)}

    def demo(self) -> list[dict]:
        logs, capture = write_demo_evidence(WORK / "demo")
        return [self.open(str(path)) for path in (*logs, capture)]

    def add_sigma(self, rows: str) -> int:
        """Add prepared Sigma rules and scan the logs again."""
        rules = json.loads(rows)
        with get_connection(self._db) as conn:
            conn.execute("BEGIN")
            conn.executemany(
                "INSERT OR REPLACE INTO detection_rules (rule_id, kind, title, severity, definition, created_at) VALUES (?, 'sigma', ?, ?, ?, '')",
                [(r[0], r[1], r[2], json.dumps(r[3])) for r in rules],
            )
            conn.execute("COMMIT")
        self._detection.rules_changed()
        return len(rules)

    def scan_logs_again(self) -> None:
        self._detection.scan_logs()

    # ------------------------------------------------------------------ #
    # What the page shows
    # ------------------------------------------------------------------ #
    def overview(self) -> dict:
        with get_connection(self._db) as conn:
            found = load_findings(conn, limit=5000)
        order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
        found.sort(key=lambda f: f.timestamp or "", reverse=True)
        found.sort(key=lambda f: order.get(f.severity, 4))
        return {
            "files": self._files,
            "captures": self._captures,
            "findings": [
                {
                    "id": f.finding_id, "severity": f.severity, "confidence": f.confidence, "title": f.title,
                    "explanation": f.explanation, "meaning": f.interpretation, "rule": f.detection_rule,
                    "technique": f.observed_data.get("mitre_technique"), "technique_name": f.observed_data.get("mitre_name"),
                    "time": f.timestamp, "file": Path(f.source_file or "").name, "where": f.record_reference, "status": f.status,
                    "ip": f.source_ip,
                    "observed": {k: v for k, v in f.observed_data.items() if v not in (None, "", [], {}) and not k.startswith("mitre_")},
                }
                for f in found
            ],
            "stories": [story_data(s) for s in build_stories([f for f in found if f.status != "dismissed"])],
        }

    def events(self, evidence_id: int, text: str, page: int) -> dict:
        """Return one page of a log's events that contain ``text``."""
        where, args = "evidence_id = ?", [evidence_id]
        for word in text.split():
            where += " AND instr(lower(coalesce(message,'') || ' ' || coalesce(source_ip,'') || ' ' || coalesce(username,'') || ' ' ||" \
                     " coalesce(hostname,'') || ' ' || coalesce(event_id,'') || ' ' || coalesce(source,'')), ?) > 0"
            args.append(word.lower())
        with get_connection(self._db) as conn:
            total = conn.execute(f"SELECT COUNT(*) FROM events WHERE {where}", args).fetchone()[0]
            rows = conn.execute(
                f"SELECT timestamp, source, event_id, source_ip, username, hostname, message, line_number FROM events WHERE {where}"
                " ORDER BY id LIMIT ? OFFSET ?", (*args, PAGE, page * PAGE),
            ).fetchall()
        return {"total": total, "pages": max(1, -(-total // PAGE)), "rows": [list(r) for r in rows]}

    def set_status(self, finding_id: str, status: str) -> None:
        self._detection.set_status(finding_id, status)

    def find(self, text: str) -> list:
        return find_indicators(text)

    def report(self, kind: str) -> str:
        with get_connection(self._db) as conn:
            found = load_findings(conn, limit=5000)
        for f in found:
            f.source_file = Path(f.source_file or "").name
        if kind == "csv":
            out = io.StringIO()
            sheet = csv.writer(out)
            sheet.writerow(("severity", "title", "technique", "source_ip", "time", "file", "status", "explanation"))
            for f in found:
                row = (f.severity, f.title, f.observed_data.get("mitre_technique"), f.source_ip, f.timestamp, f.source_file, f.status, f.explanation)
                # A leading sign would make a spreadsheet run the text as a formula.
                sheet.writerow([f"'{v}" if str(v or "").startswith(("=", "+", "-", "@", "\t", "\r")) else v for v in row])
            return out.getvalue()
        exporter = ReportExporter(output_dir=WORK / "reports")
        write = exporter.export_json if kind == "json" else exporter.export_html
        return write(report_data(found), "sentinel-report").read_text(encoding="utf-8")
