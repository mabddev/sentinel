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
from PySide6.QtGui import QGuiApplication
from PySide6.QtWidgets import (
    QComboBox,
    QFileDialog,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QMenu,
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
from sentinel.core.query import EVENT_FIELDS, around, event_condition, matches, parse
from sentinel.gui.search_widgets import SavedSearches, search_help
from sentinel.gui.theme import make_mono_font
from sentinel.gui.widgets import NoticeBanner, PageHeader, make_table
from sentinel.modules.detection.decode import decoded_parts
from sentinel.modules.detection.logins import login_summary
from sentinel.modules.detection.service import DetectionService, scan_note
from sentinel.modules.logs.importer import LogImporter
from sentinel.modules.logs.preset import build_default_registry

log = get_logger(__name__)

COLUMNS = [
    ("timestamp", "Time"),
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

_INTRO = (
    "Reads Windows event logs (.evtx, .xml), syslog, the systemd journal, audit and login records, web server logs, JSON, CSV, and plain text, also compressed. "
    "Files are never changed."
)
PAGE = 5000  # rows shown at a time
_SEARCHED = [key for key, _label in COLUMNS] + ["destination_ip"]


def event_searches(record: dict, current: str = "") -> list[tuple[str, str]]:
    """Return ``(label, search)`` for the things in an event that can be searched for."""
    found = []
    for field, column, label in (("ip", "source_ip", "address"), ("user", "username", "user"), ("host", "hostname", "computer"), ("id", "event_id", "event ID")):
        value = str(record.get(column) or "").replace('"', "")
        if value:
            term = f'{field}:"{value}"' if " " in value else f"{field}:{value}"
            found.append((f"Only {label} {value}", term))
            found.append((f"Leave out {label} {value}", f"{current} -{term}".strip()))
    close = around(record.get("timestamp"), minutes=5)
    if close:
        found.append(("What happened 5 minutes before and after", " ".join(close)))
    return found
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
            value = row.get(col)
            return str(value)[:19].replace("T", " ") if col == "timestamp" and value else value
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

    REMEMBERED = ("search",)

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
        self._logins_job_id: Optional[str] = None
        self._logins_old = True  # the list has to be made again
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

        self.cancel_btn.hide()  # shown while a file is being read
        self.refresh_btn.hide()  # F5 does the same
        header.add_action(self.cancel_btn)
        header.add_action(self.parser_combo)
        header.add_action(self.import_btn)
        layout.addWidget(header)

        self.banner = NoticeBanner(
            _INTRO,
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
        self.search.setPlaceholderText('Filter, for example "failed password" ip:203.0.113.66, or type a question and press Enter: who failed to log in yesterday?')
        self.search.setToolTip(search_help(EVENT_FIELDS))
        self.search.setClearButtonEnabled(True)
        self.search.textChanged.connect(self._on_search_changed)
        toolbar.addWidget(self.search, stretch=1)
        self.saved_searches = SavedSearches(self.search, "events", tuple(EVENT_FIELDS), ('"failed password"', "user:root -cron", "id:4625", "severity:error"))
        toolbar.addWidget(self.saved_searches)
        events_layout.addLayout(toolbar)

        splitter = QSplitter(Qt.Orientation.Vertical)

        self.table = QTableView()
        self.model = EventTableModel()
        self.table.setModel(self.model)
        self.table.setSelectionBehavior(QTableView.SelectionBehavior.SelectRows)
        self.table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.ResizeToContents)
        self.table.horizontalHeader().setStretchLastSection(True)
        self.table.setAlternatingRowColors(True)
        self.table.verticalHeader().setVisible(False)
        self.table.selectionModel().selectionChanged.connect(self._on_selection_changed)
        self.table.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self.table.customContextMenuRequested.connect(self._show_event_menu)
        self.table.setToolTip("Right-click an event to filter by its address, user, or time.")
        splitter.addWidget(self.table)

        self.detail = QTextEdit()
        self.detail.setReadOnly(True)
        self.detail.setFont(make_mono_font())
        self.detail.setPlaceholderText("Select an event to inspect the original record and source-specific fields.")
        self.detail.hide()  # until an event is selected
        splitter.addWidget(self.detail)
        splitter.setStretchFactor(0, 2)
        splitter.setStretchFactor(1, 1)
        events_layout.addWidget(splitter, stretch=1)

        self.tabs.addTab(events_tab, "Events")

        # --- Logins tab ---------------------------------------------- #
        self.logins_table = make_table(["Address", "User", "Failed", "Succeeded", "First (UTC)", "Last (UTC)", "Computers", "Files"], stretch=7)
        self.logins_table.setToolTip("Double-click a row to see its events.")
        self.logins_table.cellDoubleClicked.connect(self._show_login_events)
        self.tabs.addTab(self.logins_table, "Logins")
        self.tabs.currentChanged.connect(lambda _index: self._load_logins())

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
            "All files (*);;Log files (*.log *.txt *.json *.jsonl *.csv *.evtx *.xml *.gz *.xz *.bz2 *.journal)",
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
        self.cancel_btn.show()
        self.banner.set_notice(f"Importing {file_path.name}…", kind="info")

        def _do_import(cancel=None):
            importer = LogImporter(self._registry, self._db_path)
            evidence = importer.import_file(file_path, parser_name=parser_name, cancel=cancel)
            return evidence, scan_note(self._detection, lambda d: d.scan_logs(evidence.id, cancel=cancel))

        self._import_job_id = self._job_manager.submit(_do_import)
        return self._import_job_id

    def _on_job_completed(self, job_id: str, result) -> None:
        if job_id == self._logins_job_id:
            self._logins_job_id = None
            self._show_logins(result)
            return
        if job_id == self._search_job_id:
            self._search_job_id = None
            text, rows = result
            if text == self.search.text():
                self._show_rows(rows)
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
        self.cancel_btn.hide()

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
        if job_id == self._search_job_id:
            self._search_job_id = None
            self.status.setText(f"The search did not work. {error}")
        if job_id == self._logins_job_id:
            self._logins_job_id = None
        if job_id != self._import_job_id:
            return
        self._end_import()
        self.banner.set_notice(f"The file could not be opened. {error}", kind="danger")
        self.finished.emit()

    # ------------------------------------------------------------------ #
    # Data loading
    # ------------------------------------------------------------------ #
    def set_db_path(self, db_path: Path) -> None:
        self._db_path = Path(db_path)
        self.refresh(show_errors=False)

    def refresh(self, *, show_errors: bool = True) -> None:
        """Load events and evidence provenance from SQLite (paginated)."""
        self._logins_old = True
        try:
            with get_connection(self._db_path) as conn:
                rows = conn.execute(f"{_EVENTS} ORDER BY timestamp DESC LIMIT {PAGE}").fetchall()
                self._total = conn.execute("SELECT COUNT(*) FROM events").fetchone()[0]
                if self._total and self.banner.text() == _INTRO:
                    self.banner.hide()  # the user knows by now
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
            self._load_logins()
            self.status_message.emit(f"{len(data)} events loaded.")
        except Exception:
            log.exception("Failed to load events")
            self._all_rows = []
            self._show_rows([])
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
            self._show_rows(list(self._all_rows))
            note = f" The newest {PAGE:,} are shown; the filter searches all of them." if self._total > len(self._all_rows) else ""
            self.status.setText(f"{self._total:,} events.{note}")
            return
        terms = parse(text, EVENT_FIELDS)
        filtered = [
            r for r in self._all_rows
            if matches(
                terms, " ".join(str(r.get(c) or "")[:19 if c == "timestamp" else None] for c in _SEARCHED).lower(),
                {name: " ".join(str(r.get(c) or "") for c in columns) for name, columns in EVENT_FIELDS.items()}, r["timestamp"],
            )
        ]
        self._show_rows(filtered)
        self.status.setText(f"{len(filtered):,} events match '{text}'.")
        if self._total > len(self._all_rows):
            self.status.setText("Searching all events…")
            self._search_timer.start()

    def _show_rows(self, rows: list[dict]) -> None:
        """Show events, without the columns that are empty in all of them."""
        self.model.set_rows(rows)
        for c, (key, _label) in enumerate(COLUMNS):
            self.table.setColumnHidden(c, bool(rows) and key != "message" and not any(r.get(key) for r in rows))

    def _search_all(self) -> None:
        """Search events that are too many to keep in memory."""
        text, db_path = self.search.text(), self._db_path
        if not text or self._search_job_id:
            return
        condition, values = event_condition(text)

        def _work():
            with get_connection(db_path) as conn:
                found = conn.execute(f"{_EVENTS} WHERE {condition} ORDER BY timestamp DESC LIMIT {PAGE}", values)
                return text, [dict(r) for r in found]

        self._search_job_id = self._job_manager.submit(_work)

    def _on_search_changed(self, text: str) -> None:
        """Filter the table client-side by search text."""
        self._apply_filter(text)

    def show_events(self, text: str) -> None:
        """Show the events that match a search."""
        self.tabs.setCurrentIndex(0)
        self.search.setText(text)

    def show_file(self, file_path: str) -> None:
        """Select an imported file."""
        self.tabs.setCurrentWidget(self.evidence_table.parentWidget())
        for r in range(self.evidence_table.rowCount()):
            if self.evidence_table.item(r, 0).text() == file_path:
                self.evidence_table.selectRow(r)
                return

    def _show_event_menu(self, position) -> None:
        record = self.model.row_at(self.table.indexAt(position).row())
        if record is None:
            return
        menu = QMenu(self)
        for label, text in event_searches(record, self.search.text().strip()):
            menu.addAction(label.replace("&", "&&"), lambda t=text: self.search.setText(t))
        menu.addAction("Copy the original record", lambda: QGuiApplication.clipboard().setText(str(record.get("raw_event") or "")))
        menu.exec(self.table.viewport().mapToGlobal(position))

    # ------------------------------------------------------------------ #
    # Logins
    # ------------------------------------------------------------------ #
    def _load_logins(self) -> None:
        if self.tabs.currentWidget() is self.logins_table and self._logins_old and self._logins_job_id is None:
            self._logins_old = False
            db_path = self._db_path
            self._logins_job_id = self._job_manager.submit(lambda cancel=None: login_summary(db_path, cancel=cancel))

    def _show_logins(self, rows: list[dict]) -> None:
        self.logins_table.setRowCount(min(len(rows), PAGE))
        for r, row in enumerate(rows[:PAGE]):
            values = [row["ip"], row["user"], row["failed"], row["succeeded"], row["first"], row["last"], row["hosts"], row["files"]]
            for c, value in enumerate(values):
                text = str(value or "")[:19].replace("T", " ") if c in (4, 5) else str(value)
                item = QTableWidgetItem(text)
                item.setToolTip(text)
                self.logins_table.setItem(r, c, item)
        self._load_logins()  # more evidence may have arrived meanwhile

    def _show_login_events(self, row: int, _column: int) -> None:
        # The address is not a field of every login record, so it is searched for in the whole event.
        self.show_events(" ".join(f'"{self.logins_table.item(row, c).text()}"' for c in (0, 1) if self.logins_table.item(row, c).text() not in ("", "(empty)")))

    # ------------------------------------------------------------------ #
    # Selection -> detail
    # ------------------------------------------------------------------ #
    def _on_selection_changed(self, selected, _deselected) -> None:
        indexes = selected.indexes()
        if not indexes:
            self.detail.clear()
            self.detail.hide()
            return
        row = indexes[0].row()
        record = self.model.row_at(row)
        if record is None:
            return
        self.detail.setPlainText(self._format_detail(record))
        self.detail.show()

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
        ]
        hidden = decoded_parts(f"{record.get('message') or ''} {record.get('raw_event') or ''}")
        if hidden:
            lines += ["--- Hidden in Base64 ---", *hidden, ""]
        lines.append("--- Raw event ---")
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
