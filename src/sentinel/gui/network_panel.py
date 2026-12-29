"""Network Forensics panel for SENTINEL.

Uses the built-in streaming :class:`~sentinel.modules.network.PcapParser` on a
background thread to inspect PCAP/PCAPNG captures without requiring Scapy or
TShark, and scans them for suspicious activity.  Also provides an IP/domain indicator extractor backed by
:mod:`sentinel.modules.network.extraction`.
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
    QLabel,
    QPlainTextEdit,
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
from sentinel.gui.theme import make_mono_font
from sentinel.gui.widgets import MetricTile, NoticeBanner, PageHeader
from sentinel.modules.detection.service import DetectionService, scan_note
from sentinel.modules.network.extraction import extract_domains, extract_ips
from sentinel.modules.network.pcap_parser import PcapParseResult, PcapParser

log = get_logger(__name__)

MAX_ROWS = 2000  # shown per table; every record is still scanned and saved


class NetworkPanel(QWidget):
    """Packet capture inspection and indicator extraction workspace."""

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

        self.tabs = QTabWidget()

        # Conversations
        self.conv_table = self._make_table(
            ["Source IP", "Dest IP", "Src Port", "Dst Port", "Protocol", "Packets", "Bytes", "First seen", "Last seen"]
        )
        self.tabs.addTab(self.conv_table, "Conversations")

        # DNS queries
        self.dns_table = self._make_table(["Timestamp", "Query name", "Type", "Source IP", "Dest IP"])
        self.tabs.addTab(self.dns_table, "DNS queries")

        # Web requests and TLS server names
        self.web_table = self._make_table(["Timestamp", "Kind", "Source IP", "Dest IP", "Host", "Request", "User agent"])
        self.tabs.addTab(self.web_table, "Web and TLS")

        # Packets (capped display for low-resource safety)
        self.pkt_table = self._make_table(["Timestamp", "Source IP", "Dest IP", "Protocol", "Length", "DNS"])
        self.tabs.addTab(self.pkt_table, "Packets")

        # Saved captures
        self.saved_table = self._make_table(["File", "Packets", "Start", "End", "SHA-256", "Imported", "Diagnostics"])
        self.tabs.addTab(self.saved_table, "Saved captures")

        # Indicator extractor utility
        extract_tab = QWidget()
        ex_layout = QVBoxLayout(extract_tab)
        ex_layout.setContentsMargins(10, 10, 10, 10)
        ex_layout.setSpacing(8)
        ex_layout.addWidget(QLabel("Paste log lines, headers, or notes to extract valid IPv4 addresses and domains:"))
        self.extract_input = QPlainTextEdit()
        self.extract_input.setFont(make_mono_font())
        self.extract_input.setPlaceholderText("e.g. GET https://suspicious.example/path from 192.0.2.10 (invalid 999.9.9.9 ignored)")
        ex_layout.addWidget(self.extract_input, stretch=1)

        ex_btn_row = QHBoxLayout()
        self.extract_btn = QPushButton("Extract indicators")
        self.extract_btn.setObjectName("primaryButton")
        self.extract_btn.clicked.connect(self._run_extract)
        ex_btn_row.addStretch(1)
        ex_btn_row.addWidget(self.extract_btn)
        ex_layout.addLayout(ex_btn_row)

        self.extract_output = QPlainTextEdit()
        self.extract_output.setReadOnly(True)
        self.extract_output.setFont(make_mono_font())
        self.extract_output.setPlaceholderText("Extracted IPs and domains will appear here.")
        ex_layout.addWidget(self.extract_output, stretch=1)
        self.tabs.addTab(extract_tab, "Extract indicators")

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
        self.banner.set_notice(f"The capture could not be read: {error}", kind="danger")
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

        web = result.http_requests[:MAX_ROWS]
        self.web_table.setRowCount(len(web))
        for r, w in enumerate(web):
            for col, key in enumerate(("timestamp", "kind", "src_ip", "dst_ip", "host", "request", "user_agent")):
                self.web_table.setItem(r, col, QTableWidgetItem(w.get(key) or ""))

        dns = result.dns_queries[:MAX_ROWS]
        self.dns_table.setRowCount(len(dns))
        for r, d in enumerate(dns):
            vals = [
                d.get("timestamp") or "",
                d.get("query_name") or "",
                d.get("query_type") or "",
                d.get("src_ip") or "",
                d.get("dst_ip") or "",
            ]
            for col, v in enumerate(vals):
                self.dns_table.setItem(r, col, QTableWidgetItem(v))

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
                    SELECT file_path, packet_count, capture_start, capture_end,
                           file_hash, import_time, diagnostics
                    FROM pcap_captures
                    ORDER BY id DESC
                    LIMIT 200
                    """
                ).fetchall()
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

    def _run_extract(self) -> None:
        text = self.extract_input.toPlainText()
        ips = extract_ips(text)
        domains = extract_domains(text)
        lines = [
            f"IPv4 addresses ({len(ips)}):",
            *(f"  {ip}" for ip in ips),
            "",
            f"Domains ({len(domains)}):",
            *(f"  {d}" for d in domains),
        ]
        self.extract_output.setPlainText("\n".join(lines))
