"""Network Forensics panel for SENTINEL.

Uses the built-in streaming :class:`~sentinel.modules.network.PcapParser` on a
background thread to inspect PCAP/PCAPNG captures without requiring Scapy or
TShark, and scans them for suspicious activity.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from PySide6.QtCore import Signal
from PySide6.QtWidgets import (
    QFileDialog,
    QHBoxLayout,
    QHeaderView,
    QLineEdit,
    QPushButton,
    QTableWidget,
    QTableWidgetItem,
    QTabWidget,
    QVBoxLayout,
    QWidget,
)

from sentinel.core.database import get_connection
from sentinel.core.job_manager import JobManager
from sentinel.core.logging import get_logger
from sentinel.core.parser_registry import sha256_file
from sentinel.core.query import matches, parse
from sentinel.gui.widgets import MetricTile, NoticeBanner, PageHeader
from sentinel.modules.detection.service import DetectionService, scan_note
from sentinel.modules.evidence import record
from sentinel.modules.network.pcap_parser import PcapParseResult, PcapParser

log = get_logger(__name__)

MAX_ROWS = 2000  # shown per table; every record is still scanned and saved


class NetworkPanel(QWidget):
    """Packet capture inspection workspace."""

    data_changed = Signal()
    finished = Signal()  # reading ended, whatever the outcome
    findings_requested = Signal()

    def __init__(
        self,
        db_path: Path,
        job_manager: Optional[JobManager] = None,
        parent=None,
        *,
        detection: Optional[DetectionService] = None,
    ):
        super().__init__(parent)
        self._detection = detection
        self._db_path = Path(db_path)
        self._job_manager = job_manager or JobManager(max_concurrent=2, parent=self)
        self._parser = PcapParser()
        self._active_job_id: Optional[str] = None
        self._saved_ids: list[int] = []
        self._job_manager.job_completed.connect(self._on_job_completed)
        self._job_manager.job_failed.connect(self._on_job_failed)
        self._job_manager.job_cancelled.connect(self._on_job_cancelled)
        self._setup_ui()
        self._load_saved_captures()

    def _setup_ui(self) -> None:
        root = QVBoxLayout(self)
        root.setContentsMargins(20, 18, 20, 16)
        root.setSpacing(10)

        header = PageHeader(
            "Network Forensics",
            "Open a packet capture to see who talked to whom, DNS and web requests, and signs of an attack.",
        )
        self.open_btn = QPushButton("Open capture…")
        self.open_btn.setObjectName("primaryButton")
        self.open_btn.clicked.connect(self._open_capture_dialog)
        self.cancel_btn = QPushButton("Cancel")
        self.cancel_btn.setEnabled(False)
        self.cancel_btn.clicked.connect(self._cancel_parse)
        header.add_action(self.open_btn)
        header.add_action(self.cancel_btn)
        root.addWidget(header)

        self.banner = NoticeBanner(
            "Captures are read on this computer with a built-in parser; no other tool is needed.", kind="info"
        )
        root.addWidget(self.banner)

        # Summary metrics
        metrics = QHBoxLayout()
        metrics.setSpacing(10)
        self.tile_packets = MetricTile("Packets", "0")
        self.tile_convs = MetricTile("Conversations", "0")
        self.tile_dns = MetricTile("DNS queries", "0")
        self.tile_ips = MetricTile("Unique IPs", "0")
        for tile in (self.tile_packets, self.tile_convs, self.tile_dns, self.tile_ips):
            metrics.addWidget(tile)
        root.addLayout(metrics)

        self.search = QLineEdit()
        self.search.setPlaceholderText("Filter by address, port, protocol, or name, for example: 10.0.0.5 dns -google")
        self.search.setClearButtonEnabled(True)
        self.search.textChanged.connect(self._apply_filter)
        root.addWidget(self.search)

        self.tabs = QTabWidget()
        self.tabs.currentChanged.connect(lambda _index: self._apply_filter())

        # Conversations
        self.conv_table = self._make_table(
            ["Source IP", "Dest IP", "Src Port", "Dst Port", "Protocol", "Packets", "Bytes", "First seen", "Last seen"]
        )
        self.tabs.addTab(self.conv_table, "Conversations")

        # DNS queries

        # Web requests and TLS server names
        self.web_table = self._make_table(["Timestamp", "Kind", "Source IP", "Dest IP", "Name", "Request", "User agent"])
        self.tabs.addTab(self.web_table, "DNS and web")

        # Packets (capped display for low-resource safety)
        self.pkt_table = self._make_table(["Timestamp", "Source IP", "Dest IP", "Protocol", "Length", "DNS"])
        self.tabs.addTab(self.pkt_table, "Packets")

        # Saved captures
        self.saved_table = self._make_table(["File", "Packets", "Start", "End", "SHA-256", "Imported", "Diagnostics"])
        self.saved_table.setToolTip("Double-click a capture to see its conversations and DNS names again.")
        self.saved_table.cellDoubleClicked.connect(lambda row, _column: self.show_saved(self._saved_ids[row]))
        self.tabs.addTab(self.saved_table, "Saved captures")

        root.addWidget(self.tabs, stretch=1)

    @staticmethod
    def _make_table(headers: list[str]) -> QTableWidget:
        table = QTableWidget(0, len(headers))
        table.setHorizontalHeaderLabels(headers)
        table.verticalHeader().setVisible(False)
        table.setEditTriggers(QTableWidget.NoEditTriggers)
        table.setAlternatingRowColors(True)
        table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeToContents)
        table.horizontalHeader().setStretchLastSection(True)
        return table

    def _apply_filter(self) -> None:
        """Hide the rows of the current table that do not match."""
        table = self.tabs.currentWidget()
        terms = parse(self.search.text(), ())
        for r in range(table.rowCount()):
            text = " ".join(item.text() for c in range(table.columnCount()) if (item := table.item(r, c))).lower()
            table.setRowHidden(r, not matches(terms, text, {}, table.item(r, 0).text() if table in (self.web_table, self.pkt_table) else None))

    def show_saved(self, capture_id: int, text: str = "", *, names: bool = False) -> None:
        """Show what was stored about an earlier capture, without reading the file again."""
        with get_connection(self._db_path) as conn:
            capture = conn.execute("SELECT * FROM pcap_captures WHERE id = ?", (capture_id,)).fetchone()
            if capture is None:
                return
            talks = conn.execute("SELECT * FROM conversations WHERE capture_id = ?", (capture_id,)).fetchall()
            queries = conn.execute("SELECT * FROM dns_queries WHERE capture_id = ?", (capture_id,)).fetchall()
        result = PcapParseResult(packet_count=capture["packet_count"])
        result.conversations = {number: dict(row) for number, row in enumerate(talks)}
        result.dns_queries = [dict(row) for row in queries]
        result.addresses = {row[key] for row in talks for key in ("src_ip", "dst_ip") if row[key]}
        self._display_result(result)
        self.banner.set_notice(f"{Path(capture['file_path']).name}: open the file again to see its web requests and packets too.", kind="info")
        self.tabs.setCurrentWidget(self.web_table if names else self.conv_table)
        self.search.setText(text)
        self._apply_filter()

    def set_db_path(self, db_path: Path) -> None:
        self._db_path = Path(db_path)
        self._load_saved_captures()

    def refresh(self) -> None:
        """Reload the list of saved captures."""
        self._load_saved_captures()

    def _open_capture_dialog(self) -> None:
        path, _ = QFileDialog.getOpenFileName(
            self,
            "Open packet capture (read-only)",
            "",
            "Capture files (*.pcap *.pcapng *.cap);;All files (*)",
        )
        if not path:
            return
        self.parse_capture(Path(path))

    @property
    def current_task(self) -> str:
        """Describe the background work in progress, if any."""
        return "reading a capture" if self._active_job_id else ""

    def parse_capture(self, file_path: Path) -> str:
        self.open_btn.setEnabled(False)
        self.cancel_btn.setEnabled(True)
        self.banner.set_notice(f"Reading {file_path.name}…", kind="info")

        def _work(cancel=None):
            scanning = self._detection is not None and self._detection.automatic
            detector = self._detection.new_detector() if scanning else None
            result = self._parser.parse(
                file_path, cancel=cancel, on_packet=detector.add_packet if detector else None, keep_packets=MAX_ROWS
            )
            file_hash = sha256_file(file_path) if file_path.is_file() else ""
            file_size = file_path.stat().st_size if file_path.is_file() else 0
            note = scan_note(
                self._detection if file_hash else None,
                lambda d: d.scan_capture(result, str(file_path), file_hash, cancel=cancel, detector=detector),
            )
            return str(file_path), file_hash, file_size, result, note

        self._active_job_id = self._job_manager.submit(_work)
        return self._active_job_id

    def _cancel_parse(self) -> None:
        if self._active_job_id:
            self._job_manager.cancel(self._active_job_id)
            self.banner.set_notice("Cancellation requested…", kind="warn")

    def _on_job_completed(self, job_id: str, payload) -> None:
        if job_id != self._active_job_id:
            return
        self._active_job_id = None
        self.open_btn.setEnabled(True)
        self.cancel_btn.setEnabled(False)

        file_path, file_hash, file_size, result, note = payload
        self._display_result(result)
        self._apply_filter()
        self._persist_capture(file_path, file_hash, file_size, result)
        self._load_saved_captures()

        diag = f" Notes: {'; '.join(result.diagnostics)}" if result.diagnostics else ""
        kind = "warn" if result.diagnostics else "ok"
        self.banner.set_notice(
            f"{Path(file_path).name}: {result.packet_count:,} packets read.{note}{diag}",
            kind=kind,
            action=("Show findings", self.findings_requested.emit) if "finding(s)" in note else None,
        )
        self.data_changed.emit()
        self.finished.emit()

    def _on_job_failed(self, job_id: str, error: str) -> None:
        if job_id != self._active_job_id:
            return
        self._active_job_id = None
        self.open_btn.setEnabled(True)
        self.cancel_btn.setEnabled(False)
        self.banner.set_notice(f"The capture could not be read. {error}", kind="danger")
        self.finished.emit()

    def _on_job_cancelled(self, job_id: str) -> None:
        if job_id == self._active_job_id:
            self._active_job_id = None
            self.open_btn.setEnabled(True)
            self.cancel_btn.setEnabled(False)
            self.banner.set_notice("Cancelled. Nothing was saved.", kind="warn")
            self.finished.emit()

    def _display_result(self, result: PcapParseResult) -> None:
        self.tile_packets.set_value(result.packet_count)
        self.tile_convs.set_value(len(result.conversations))
        self.tile_dns.set_value(len(result.dns_queries))
        self.tile_ips.set_value(len(result.unique_ips))

        convs = sorted(result.conversations.values(), key=lambda c: -c["byte_count"])[:MAX_ROWS]
        self.conv_table.setRowCount(len(convs))
        for r, c in enumerate(convs):
            vals = [
                c.get("src_ip") or "",
                c.get("dst_ip") or "",
                str(c.get("src_port") or ""),
                str(c.get("dst_port") or ""),
                c.get("protocol") or "",
                str(c.get("packet_count") or 0),
                str(c.get("byte_count") or 0),
                c.get("first_seen") or "",
                c.get("last_seen") or "",
            ]
            for col, v in enumerate(vals):
                self.conv_table.setItem(r, col, QTableWidgetItem(v))

        names = [
            (w.get("timestamp"), w.get("kind"), w.get("src_ip"), w.get("dst_ip"), w.get("host"), w.get("request"), w.get("user_agent"))
            for w in result.http_requests[:MAX_ROWS]
        ]
        names += [
            (q.get("timestamp"), "DNS", q.get("src_ip"), q.get("dst_ip"), q.get("query_name"), q.get("query_type"), "")
            for q in result.dns_queries[:MAX_ROWS]
        ]
        names.sort(key=lambda row: row[0] or "")
        self.web_table.setRowCount(len(names))
        for r, row in enumerate(names):
            for col, value in enumerate(row):
                self.web_table.setItem(r, col, QTableWidgetItem(value or ""))

        display_packets = result.packets[:MAX_ROWS]
        self.pkt_table.setRowCount(len(display_packets))
        for r, p in enumerate(display_packets):
            vals = [
                p.timestamp or "",
                p.src_ip or "",
                p.dst_ip or "",
                p.protocol or "",
                str(p.length),
                p.dns_query or "",
            ]
            for col, v in enumerate(vals):
                self.pkt_table.setItem(r, col, QTableWidgetItem(v))

    def _persist_capture(self, file_path: str, file_hash: str, file_size: int, result: PcapParseResult) -> None:
        if not self._db_path or not self._db_path.exists():
            return
        try:
            now = datetime.now(timezone.utc).isoformat()
            with get_connection(self._db_path) as conn:
                conn.execute("BEGIN")
                try:
                    cur = conn.execute(
                        """
                        INSERT INTO pcap_captures
                            (file_path, file_hash, file_size, import_time, capture_start,
                             capture_end, packet_count, protocol_summary, diagnostics, status)
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            file_path,
                            file_hash,
                            file_size,
                            now,
                            result.capture_start,
                            result.capture_end,
                            result.packet_count,
                            json.dumps(result.protocol_counts),
                            "\n".join(result.diagnostics),
                            "partial" if result.diagnostics else "imported",
                        ),
                    )
                    cap_id = cur.lastrowid
                    record(conn, "File opened", f"{file_path} (SHA-256 {file_hash}, {result.packet_count} packets)")
                    for c in result.conversations.values():
                        conn.execute(
                            """
                            INSERT INTO conversations
                                (capture_id, src_ip, dst_ip, src_port, dst_port,
                                 protocol, packet_count, byte_count, first_seen, last_seen)
                            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                            """,
                            (
                                cap_id,
                                c.get("src_ip"),
                                c.get("dst_ip"),
                                c.get("src_port"),
                                c.get("dst_port"),
                                c.get("protocol"),
                                c.get("packet_count", 0),
                                c.get("byte_count", 0),
                                c.get("first_seen"),
                                c.get("last_seen"),
                            ),
                        )
                    for d in result.dns_queries:
                        conn.execute(
                            """
                            INSERT INTO dns_queries
                                (capture_id, query_name, query_type, timestamp, src_ip, dst_ip)
                            VALUES (?, ?, ?, ?, ?, ?)
                            """,
                            (
                                cap_id,
                                d.get("query_name"),
                                d.get("query_type"),
                                d.get("timestamp"),
                                d.get("src_ip"),
                                d.get("dst_ip"),
                            ),
                        )
                    conn.execute("COMMIT")
                except Exception:
                    conn.execute("ROLLBACK")
                    raise
        except Exception:
            log.exception("Failed to persist PCAP capture metadata")

    def _load_saved_captures(self) -> None:
        if not self._db_path or not self._db_path.exists():
            self.saved_table.setRowCount(0)
            return
        try:
            with get_connection(self._db_path) as conn:
                rows = conn.execute(
                    """
                    SELECT id, file_path, packet_count, capture_start, capture_end,
                           file_hash, import_time, diagnostics
                    FROM pcap_captures
                    ORDER BY id DESC
                    LIMIT 200
                    """
                ).fetchall()
            self._saved_ids = [row["id"] for row in rows]
            self.saved_table.setRowCount(len(rows))
            for r, row in enumerate(rows):
                vals = [
                    row["file_path"] or "",
                    str(row["packet_count"] or 0),
                    row["capture_start"] or "",
                    row["capture_end"] or "",
                    (row["file_hash"] or "")[:16],
                    row["import_time"] or "",
                    row["diagnostics"] or "",
                ]
                for c, v in enumerate(vals):
                    self.saved_table.setItem(r, c, QTableWidgetItem(v))
        except Exception:
            log.debug("Could not load saved captures", exc_info=True)
