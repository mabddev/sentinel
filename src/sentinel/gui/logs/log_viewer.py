"""Log Analyzer GUI panel for SENTINEL.

Displays imported events in a virtualized table with non-destructive search,
raw/source-specific record inspection, log file import (via ``LogImporter`` on
a background thread), and imported evidence provenance records.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Optional

from PySide6.QtCore import Qt, QAbstractTableModel, QModelIndex, Signal
from PySide6.QtWidgets import (
    QComboBox,
    QFileDialog,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QMessageBox,
    QPushButton,
    QSplitter,
    QTableView,
    QTableWidget,
    QTableWidgetItem,
    QTabWidget,
    QTextEdit,
    QVBoxLayout,
    QWidget,
)

from sentinel.core.database import get_connection
from sentinel.core.job_manager import JobManager
from sentinel.core.logging import get_logger
from sentinel.gui.theme import make_mono_font
from sentinel.gui.widgets import NoticeBanner, PageHeader
from sentinel.modules.detection.service import DetectionService, scan_note
from sentinel.modules.logs.importer import LogImporter
from sentinel.modules.logs.preset import build_default_registry

log = get_logger(__name__)

COLUMNS = [
    ("timestamp", "Timestamp"),
    ("platform", "Platform"),
    ("source", "Source"),
    ("event_type", "Type"),
    ("event_id", "Event ID"),
    ("severity", "Severity"),
    ("source_ip", "Source IP"),
    ("username", "Username"),
    ("hostname", "Hostname"),
    ("message", "Message"),
]


class EventTableModel(QAbstractTableModel):
    """Read-only table model for events loaded from SQLite."""

    def __init__(self, parent=None):
        super().__init__(parent)
        self._rows: list[dict] = []

    def rowCount(self, parent=QModelIndex()) -> int:
        return len(self._rows)

    def columnCount(self, parent=QModelIndex()) -> int:
        return len(COLUMNS)

    def data(self, index: QModelIndex, role=Qt.ItemDataRole.DisplayRole):
        if not index.isValid():
            return None
        row = self._rows[index.row()]
        col = COLUMNS[index.column()][0]
        if role == Qt.ItemDataRole.DisplayRole:
            return row.get(col)
        return None

    def headerData(self, section, orientation, role=Qt.ItemDataRole.DisplayRole):
        if orientation == Qt.Orientation.Horizontal and role == Qt.ItemDataRole.DisplayRole:
            return COLUMNS[section][1]
        return None

    def set_rows(self, rows: list[dict]) -> None:
        self.beginResetModel()
        self._rows = rows
        self.endResetModel()

    def row_at(self, row: int) -> Optional[dict]:
        if 0 <= row < len(self._rows):
            return self._rows[row]
        return None


class LogViewer(QWidget):
    """Event import, search, evidence provenance, and record inspection panel."""

    status_message = Signal(str)
    data_changed = Signal()

    def __init__(
        self,
        db_path,
        job_manager: Optional[JobManager] = None,
        parent=None,
        *,
        detection: Optional[DetectionService] = None,
    ):
        super().__init__(parent)
        self._detection = detection
        self._db_path = Path(db_path)
        self._job_manager = job_manager or JobManager(max_concurrent=2, parent=self)
        self._registry = build_default_registry()
        self._all_rows: list[dict] = []
        self._import_job_id: Optional[str] = None
        self._job_manager.job_completed.connect(self._on_job_completed)
        self._job_manager.job_failed.connect(self._on_job_failed)
        self._setup_ui()

    def _setup_ui(self) -> None:
        layout = QVBoxLayout(self)
        layout.setContentsMargins(20, 18, 20, 16)
        layout.setSpacing(10)

        header = PageHeader(
            "Log Analyzer",
            "Import Windows & Linux logs read-only with SHA-256 provenance, then search and inspect original records.",
        )
        self.parser_combo = QComboBox()
        self.parser_combo.addItem("Auto-detect parser", "")
        for p in self._registry.list_parsers():
            self.parser_combo.addItem(f"Force: {p.name}", p.name)
        self.parser_combo.setToolTip("Choose a parser manually or auto-detect by file content.")

        self.import_btn = QPushButton("Import log file…")
        self.import_btn.setObjectName("primaryButton")
        self.import_btn.clicked.connect(self._import_log_dialog)

        self.refresh_btn = QPushButton("Refresh")
        self.refresh_btn.clicked.connect(self.refresh)

        header.add_action(self.parser_combo)
        header.add_action(self.import_btn)
        header.add_action(self.refresh_btn)
        layout.addWidget(header)

        self.banner = NoticeBanner(
            "Supported formats: JSON/JSONL, CSV, Syslog (RFC 3164/5424), plain text, "
            "Windows Event XML, and EVTX (when python-evtx is installed).",
            kind="info",
        )
        layout.addWidget(self.banner)

        self.tabs = QTabWidget()

        # --- Events tab ---------------------------------------------- #
        events_tab = QWidget()
        events_layout = QVBoxLayout(events_tab)
        events_layout.setContentsMargins(8, 8, 8, 8)
        events_layout.setSpacing(8)

        toolbar = QHBoxLayout()
        self.search = QLineEdit()
        self.search.setPlaceholderText("Filter events by IP, username, host, event ID, or message…")
        self.search.textChanged.connect(self._on_search_changed)
        toolbar.addWidget(QLabel("Filter:"))
        toolbar.addWidget(self.search, stretch=1)
        events_layout.addLayout(toolbar)

        splitter = QSplitter(Qt.Orientation.Vertical)

        self.table = QTableView()
        self.model = EventTableModel()
        self.table.setModel(self.model)
        self.table.setSelectionBehavior(QTableView.SelectionBehavior.SelectRows)
        self.table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.ResizeToContents)
        self.table.horizontalHeader().setStretchLastSection(True)
        self.table.setAlternatingRowColors(True)
        self.table.selectionModel().selectionChanged.connect(self._on_selection_changed)
        splitter.addWidget(self.table)

        self.detail = QTextEdit()
        self.detail.setReadOnly(True)
        self.detail.setFont(make_mono_font())
        self.detail.setPlaceholderText("Select an event to inspect the original record and source-specific fields.")
        splitter.addWidget(self.detail)
        splitter.setStretchFactor(0, 2)
        splitter.setStretchFactor(1, 1)
        events_layout.addWidget(splitter, stretch=1)

        self.tabs.addTab(events_tab, "Events")

        # --- Evidence tab -------------------------------------------- #
        evidence_tab = QWidget()
        ev_layout = QVBoxLayout(evidence_tab)
        ev_layout.setContentsMargins(8, 8, 8, 8)
        self.evidence_table = QTableWidget(0, 7)
        self.evidence_table.setHorizontalHeaderLabels(
            ["File", "Parser", "Records", "Status", "SHA-256", "Imported", "Diagnostics"]
        )
        self.evidence_table.verticalHeader().setVisible(False)
        self.evidence_table.setEditTriggers(QTableWidget.NoEditTriggers)
        self.evidence_table.setAlternatingRowColors(True)
        self.evidence_table.horizontalHeader().setStretchLastSection(True)
        ev_layout.addWidget(self.evidence_table)
        self.tabs.addTab(evidence_tab, "Evidence provenance")

        layout.addWidget(self.tabs, stretch=1)

        self.status = QLabel("No events loaded.")
        self.status.setObjectName("pageSubtitle")
        layout.addWidget(self.status)

        # Load initial data without blocking startup on a modal dialog.
        self.refresh(show_errors=False)

    # ------------------------------------------------------------------ #
    # Import
    # ------------------------------------------------------------------ #
    def _import_log_dialog(self) -> None:
        file_path, _ = QFileDialog.getOpenFileName(
            self,
            "Select log evidence file (read-only)",
            "",
            "Log files (*.log *.txt *.json *.jsonl *.csv *.evtx *.xml *.gz);;All files (*)",
        )
        if not file_path:
            return
        parser_name = self.parser_combo.currentData() or None
        self.import_file(Path(file_path), parser_name=parser_name)

    @property
    def current_task(self) -> str:
        """Describe the background work in progress, if any."""
        return "importing a log file" if self._import_job_id else ""

    def import_file(self, file_path: Path, parser_name: Optional[str] = None) -> str:
        """Queue a read-only log import on the background job manager."""
        self.import_btn.setEnabled(False)
        self.banner.set_notice(f"Importing {file_path.name}…", kind="info")

        def _do_import(cancel=None):
            importer = LogImporter(self._registry, self._db_path)
            evidence = importer.import_file(file_path, parser_name=parser_name, cancel=cancel)
            return evidence, scan_note(self._detection, lambda d: d.scan_logs(evidence.id, cancel=cancel))

        self._import_job_id = self._job_manager.submit(_do_import)
        return self._import_job_id

    def _on_job_completed(self, job_id: str, result) -> None:
        if job_id != self._import_job_id:
            return
        self._import_job_id = None
        self.import_btn.setEnabled(True)
        result, detections = result
        short_hash = result.file_hash[:12] if result.file_hash else ""
        msg = (
            f"Imported {Path(result.file_path).name}: {result.record_count} events "
            f"(parser: {result.parser_name}, SHA-256: {short_hash}…, status: {result.status}).{detections}"
        )
        kind = "ok" if result.status == "imported" else "warn"
        self.banner.set_notice(msg, kind=kind)
        self.refresh(show_errors=False)
        self.data_changed.emit()

    def _on_job_failed(self, job_id: str, error: str) -> None:
        if job_id != self._import_job_id:
            return
        self._import_job_id = None
        self.import_btn.setEnabled(True)
        self.banner.set_notice(f"Import failed: {error}", kind="danger")

    # ------------------------------------------------------------------ #
    # Data loading
    # ------------------------------------------------------------------ #
    def set_db_path(self, db_path: Path) -> None:
        self._db_path = Path(db_path)
        self.refresh(show_errors=False)

    def refresh(self, *, show_errors: bool = True) -> None:
        """Load events and evidence provenance from SQLite (paginated)."""
        try:
            with get_connection(self._db_path) as conn:
                rows = conn.execute(
                    """
                    SELECT timestamp, platform, source, event_type, event_id,
                           severity, source_ip, destination_ip, username,
                           hostname, message, raw_event, source_specific, id
                    FROM events
                    ORDER BY timestamp DESC
                    LIMIT 5000
                    """
                ).fetchall()
                ev_rows = conn.execute(
                    """
                    SELECT file_path, parser_name, record_count, status,
                           file_hash, import_time, diagnostics
                    FROM evidence
                    ORDER BY id DESC
                    LIMIT 500
                    """
                ).fetchall()
            data = [dict(r) for r in rows]
            self._all_rows = data
            self._apply_filter(self.search.text())
            self._populate_evidence([dict(r) for r in ev_rows])
            self.status_message.emit(f"{len(data)} events loaded.")
        except Exception:
            log.exception("Failed to load events")
            self._all_rows = []
            self.model.set_rows([])
            self.evidence_table.setRowCount(0)
            self.status.setText("Failed to load events from the database.")
            if show_errors:
                QMessageBox.warning(self, "Error", "Failed to load events from the database.")

    def _populate_evidence(self, rows: list[dict]) -> None:
        self.evidence_table.setRowCount(len(rows))
        for i, row in enumerate(rows):
            vals = [
                row.get("file_path") or "",
                row.get("parser_name") or "",
                str(row.get("record_count") or 0),
                row.get("status") or "",
                (row.get("file_hash") or "")[:16],
                row.get("import_time") or "",
                row.get("diagnostics") or "",
            ]
            for c, val in enumerate(vals):
                self.evidence_table.setItem(i, c, QTableWidgetItem(val))

    def _apply_filter(self, text: str) -> None:
        """Filter cached rows without discarding unloaded matches."""
        if not text:
            self.model.set_rows(list(self._all_rows))
            self.status.setText(f"{len(self._all_rows)} events loaded.")
            return
        pattern = text.lower()
        filtered = [
            r for r in self._all_rows
            if any(pattern in str(r.get(c[0], "") or "").lower() for c in COLUMNS)
        ]
        self.model.set_rows(filtered)
        self.status.setText(f"{len(filtered)} events matching '{text}'.")

    def _on_search_changed(self, text: str) -> None:
        """Filter the table client-side by search text."""
        self._apply_filter(text)

    # ------------------------------------------------------------------ #
    # Selection -> detail
    # ------------------------------------------------------------------ #
    def _on_selection_changed(self, selected, _deselected) -> None:
        indexes = selected.indexes()
        if not indexes:
            self.detail.clear()
            return
        row = indexes[0].row()
        record = self.model.row_at(row)
        if record is None:
            return
        self.detail.setPlainText(self._format_detail(record))

    @staticmethod
    def _format_detail(record: dict) -> str:
        lines = [
            f"DB id: {record.get('id')}",
            f"Timestamp: {record.get('timestamp')}",
            f"Platform: {record.get('platform')}",
            f"Source: {record.get('source')}",
            f"Event type: {record.get('event_type')}",
            f"Event ID: {record.get('event_id')}",
            f"Severity: {record.get('severity')}",
            f"Source IP: {record.get('source_ip')}",
            f"Destination IP: {record.get('destination_ip')}",
            f"Username: {record.get('username')}",
            f"Hostname: {record.get('hostname')}",
            f"Message: {record.get('message')}",
            "",
            "--- Raw event ---",
        ]
        try:
            raw = json.loads(record.get("raw_event") or "{}")
            lines.append(json.dumps(raw, indent=2, default=str))
        except Exception:
            lines.append(str(record.get("raw_event")))
        lines.append("")
        lines.append("--- Source-specific ---")
        try:
            ss = json.loads(record.get("source_specific") or "{}")
            lines.append(json.dumps(ss, indent=2, default=str))
        except Exception:
            lines.append(str(record.get("source_specific")))
        return "\n".join(lines)
