"""Log Analyzer GUI panel for SENTINEL.

Displays imported events in a virtualized table with search/filter, and lets
users inspect the original record behind every event.  Built with Qt model/view
for large-table efficiency (spec section 15 low-resource UI rules).
"""

from __future__ import annotations

import json
from typing import Optional

from PySide6.QtCore import Qt, QAbstractTableModel, QModelIndex, Signal
from PySide6.QtWidgets import (
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QMessageBox,
    QPushButton,
    QSplitter,
    QTableView,
    QTextEdit,
    QVBoxLayout,
    QWidget,
)

from sentinel.core.database import get_connection
from sentinel.core.logging import get_logger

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
    """Event search / inspection panel."""

    status_message = Signal(str)

    def __init__(self, db_path, parent=None):
        super().__init__(parent)
        self._db_path = db_path
        self._all_rows: list[dict] = []
        self._setup_ui()

    def _setup_ui(self) -> None:
        layout = QVBoxLayout(self)
        layout.setContentsMargins(12, 12, 12, 12)
        layout.setSpacing(8)

        # --- Toolbar: search + refresh ------------------------------- #
        toolbar = QHBoxLayout()
        self.search = QLineEdit()
        self.search.setPlaceholderText("Search events (IP, username, message, event ID)...")
        self.search.textChanged.connect(self._on_search_changed)
        self.refresh_btn = QPushButton("Refresh")
        self.refresh_btn.clicked.connect(self.refresh)
        toolbar.addWidget(QLabel("Filter:"))
        toolbar.addWidget(self.search, stretch=1)
        toolbar.addWidget(self.refresh_btn)
        layout.addLayout(toolbar)

        # --- Splitter: table + detail -------------------------------- #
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
        self.detail.setPlaceholderText("Select an event to inspect the original record.")
        splitter.addWidget(self.detail)
        splitter.setStretchFactor(0, 2)
        splitter.setStretchFactor(1, 1)

        layout.addWidget(splitter)

        self.status = QLabel("No events loaded.")
        layout.addWidget(self.status)

        # Load initial data without blocking startup on a modal dialog.
        self.refresh(show_errors=False)

    # ------------------------------------------------------------------ #
    # Data loading
    # ------------------------------------------------------------------ #
    def refresh(self, *, show_errors: bool = True) -> None:
        """Load events from the database (paginated)."""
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
            data = [dict(r) for r in rows]
            self._all_rows = data
            self._apply_filter(self.search.text())
            self.status_message.emit(f"{len(data)} events loaded.")
        except Exception:
            log.exception("Failed to load events")
            self._all_rows = []
            self.model.set_rows([])
            self.status.setText("Failed to load events from the database.")
            if show_errors:
                QMessageBox.warning(self, "Error", "Failed to load events from the database.")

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
        pretty = self._format_detail(record)
        self.detail.setPlainText(pretty)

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

