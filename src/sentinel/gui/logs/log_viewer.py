"""Log Analyzer GUI panel for SENTINEL.

Displays imported events in a virtualized table with non-destructive search,
raw/source-specific record inspection, log file import (via ``LogImporter`` on
a background thread), and imported evidence provenance records.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Optional

from PySide6.QtCore import QAbstractTableModel, QModelIndex, Qt, QTimer, Signal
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

PAGE = 5000  # rows shown at a time
_EVENTS = """
    SELECT timestamp, platform, source, event_type, event_id, severity, source_ip, destination_ip, username,
           hostname, message, raw_event, source_specific, id
    FROM events
"""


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
    finished = Signal()  # an import ended, whatever the outcome
    findings_requested = Signal()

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
        self._search_job_id: Optional[str] = None
        self._evidence_ids: list[int] = []
        self._total = 0
        self._search_timer = QTimer(self)
        self._search_timer.setSingleShot(True)
        self._search_timer.setInterval(350)  # wait until the user stops typing
        self._search_timer.timeout.connect(self._search_all)
        self._job_manager.job_cancelled.connect(self._on_job_cancelled)
        self._job_manager.job_completed.connect(self._on_job_completed)
        self._job_manager.job_failed.connect(self._on_job_failed)
        self._setup_ui()

    def _setup_ui(self) -> None:
        layout = QVBoxLayout(self)
        layout.setContentsMargins(20, 18, 20, 16)
        layout.setSpacing(10)

        header = PageHeader(
            "Log Analyzer",
            "Open Windows, Linux, and application logs, search them, and see each original record.",
        )
        self.parser_combo = QComboBox()
        self.parser_combo.addItem("Detect the format", "")
        for p in self._registry.list_parsers():
            self.parser_combo.addItem(f"Read as {p.name}", p.name)
        self.parser_combo.setToolTip("Choose a format yourself if a file is read the wrong way.")

        self.import_btn = QPushButton("Open log…")
        self.import_btn.setObjectName("primaryButton")
        self.import_btn.clicked.connect(self._import_log_dialog)

        self.cancel_btn = QPushButton("Cancel")
        self.cancel_btn.setEnabled(False)
        self.cancel_btn.clicked.connect(self._cancel_import)

        self.refresh_btn = QPushButton("Refresh")
        self.refresh_btn.clicked.connect(self.refresh)

        header.add_action(self.parser_combo)
        header.add_action(self.import_btn)
        header.add_action(self.cancel_btn)
        header.add_action(self.refresh_btn)
        layout.addWidget(header)

        self.banner = NoticeBanner(
            "Reads Windows event logs (.evtx, .xml), syslog, web server logs, JSON, CSV, and plain text, also as .gz. "
            "Files are never changed.",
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
            ["File", "Format", "Events", "Status", "SHA-256", "Imported", "Problems"]
        )
        self.evidence_table.verticalHeader().setVisible(False)
        self.evidence_table.setEditTriggers(QTableWidget.NoEditTriggers)
        self.evidence_table.setAlternatingRowColors(True)
        self.evidence_table.horizontalHeader().setStretchLastSection(True)
        self.evidence_table.setSelectionBehavior(QTableWidget.SelectRows)
        self.evidence_table.setSelectionMode(QTableWidget.SingleSelection)
        self.evidence_table.itemSelectionChanged.connect(
            lambda: self.remove_btn.setEnabled(self._detection is not None and bool(self.evidence_table.selectedItems()))
        )
        ev_layout.addWidget(self.evidence_table)
        self.remove_btn = QPushButton("Remove selected file…")
        self.remove_btn.setToolTip("Removes its events and findings from SENTINEL. The file on disk stays.")
        self.remove_btn.setEnabled(False)
        self.remove_btn.clicked.connect(self._remove_selected)
        ev_layout.addWidget(self.remove_btn, alignment=Qt.AlignLeft)
        self.tabs.addTab(evidence_tab, "Imported files")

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
        self.cancel_btn.setEnabled(True)
        self.banner.set_notice(f"Importing {file_path.name}…", kind="info")

        def _do_import(cancel=None):
            importer = LogImporter(self._registry, self._db_path)
            evidence = importer.import_file(file_path, parser_name=parser_name, cancel=cancel)
            return evidence, scan_note(self._detection, lambda d: d.scan_logs(evidence.id, cancel=cancel))

        self._import_job_id = self._job_manager.submit(_do_import)
        return self._import_job_id

    def _on_job_completed(self, job_id: str, result) -> None:
        if job_id == self._search_job_id:
            self._search_job_id = None
            text, rows = result
            if text == self.search.text():
                self.model.set_rows(rows)
                more = f" (the newest {PAGE:,} are shown)" if len(rows) == PAGE else ""
                self.status.setText(f"{len(rows):,} events match '{text}'{more}.")
            else:
                self._search_timer.start()
            return
        if job_id != self._import_job_id:
            return
        self._end_import()
        result, detections = result
        name, count = Path(result.file_path).name, f"{result.record_count:,}"
        if result.record_count:
            text = f"{name}: {count} events read.{detections}"
        else:
            text = f"{name}: no events could be read."
        if result.diagnostics:
            text += f" {len(result.diagnostics)} problem(s), for example: {result.diagnostics[0]}"
        action = ("Show findings", self.findings_requested.emit) if "finding(s)" in detections else None
        self.banner.set_notice(text, kind="warn" if result.diagnostics or action else "ok", action=action)
        self.refresh(show_errors=False)
        self.data_changed.emit()
        self.finished.emit()

    def _end_import(self) -> None:
        self._import_job_id = None
        self.import_btn.setEnabled(True)
        self.cancel_btn.setEnabled(False)

    def _cancel_import(self) -> None:
        if self._import_job_id:
            self._job_manager.cancel(self._import_job_id)
            self.banner.set_notice("Cancelling…", kind="info")

    def _on_job_cancelled(self, job_id: str) -> None:
        if job_id == self._import_job_id:
            self._end_import()
            self.banner.set_notice("Cancelled.", kind="warn")
            self.refresh(show_errors=False)
            self.finished.emit()

    def _remove_selected(self) -> None:
        row = self.evidence_table.currentRow()
        if not 0 <= row < len(self._evidence_ids) or self._detection is None:
            return
        name = Path(self.evidence_table.item(row, 0).text()).name
        question = f"Remove {name} with its events and findings from SENTINEL? The file on disk stays."
        if QMessageBox.question(self, "Remove file", question) == QMessageBox.Yes:
            self._detection.remove_evidence(self._evidence_ids[row])
            self.banner.set_notice(f"{name} removed.", kind="ok")
            self.refresh(show_errors=False)
            self.data_changed.emit()

    def _on_job_failed(self, job_id: str, error: str) -> None:
        if job_id != self._import_job_id:
            return
        self._end_import()
        self.banner.set_notice(f"The file could not be opened: {error}", kind="danger")
        self.finished.emit()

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
                rows = conn.execute(f"{_EVENTS} ORDER BY timestamp DESC LIMIT {PAGE}").fetchall()
                self._total = conn.execute("SELECT COUNT(*) FROM events").fetchone()[0]
                ev_rows = conn.execute(
                    """
                    SELECT id, file_path, parser_name, record_count, status,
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
        self._evidence_ids = [row["id"] for row in rows]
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
            note = f" The newest {PAGE:,} are shown; the filter searches all of them." if self._total > len(self._all_rows) else ""
            self.status.setText(f"{self._total:,} events.{note}")
            return
        pattern = text.lower()
        filtered = [
            r for r in self._all_rows
            if any(pattern in str(r.get(c[0], "") or "").lower() for c in COLUMNS)
        ]
        self.model.set_rows(filtered)
        self.status.setText(f"{len(filtered):,} events match '{text}'.")
        if self._total > len(self._all_rows):
            self.status.setText("Searching all events…")
            self._search_timer.start()

    def _search_all(self) -> None:
        """Search events that are too many to keep in memory."""
        text, db_path = self.search.text(), self._db_path
        if not text or self._search_job_id:
            return
        columns = " || ' ' || ".join(f"coalesce({key}, '')" for key, _label in COLUMNS)

        def _work():
            with get_connection(db_path) as conn:
                found = conn.execute(f"{_EVENTS} WHERE instr(lower({columns}), ?) > 0 ORDER BY timestamp DESC LIMIT {PAGE}", (text.lower(),))
                return text, [dict(r) for r in found]

        self._search_job_id = self._job_manager.submit(_work)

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
