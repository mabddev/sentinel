"""Operational dashboard for SENTINEL.

Shows live workspace counts from SQLite, detected optional CLI tools, and
quick navigation links into analysis modules.  Refreshes strictly on demand
(no polling timers, zero animations) to stay lightweight.
"""

from __future__ import annotations

from pathlib import Path
from typing import Optional

from PySide6.QtCore import Qt, Signal
from PySide6.QtWidgets import (
    QGridLayout,
    QGroupBox,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QPushButton,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from sentinel import __version__
from sentinel.core.database import get_connection
from sentinel.core.logging import get_logger
from sentinel.gui.widgets import MetricTile, NoticeBanner, PageHeader
from sentinel.modules.adapters.registry import build_default_registry as build_adapter_registry

log = get_logger(__name__)

_QUICK_NAV = [
    ("Import & analyze logs", "logs"),
    ("Inspect packet captures", "network"),
    ("Identify or audit hashes", "hashes"),
    ("Check IOCs & Tor relays", "intelligence"),
    ("Build firewall & SSH configs", "config"),
    ("Review investigations & reports", "investigations"),
]


class Dashboard(QWidget):
    """Lightweight read-only overview of the current SENTINEL workspace."""

    navigate_requested = Signal(str)

    def __init__(self, db_path: Optional[Path] = None, parent: QWidget | None = None):
        super().__init__(parent)
        self._db_path = db_path
        self._setup_ui()
        self.refresh()

    def _setup_ui(self) -> None:
        root = QVBoxLayout(self)
        root.setContentsMargins(20, 18, 20, 16)
        root.setSpacing(14)

        header = PageHeader(
            "Dashboard",
            f"SENTINEL v{__version__} — offline-first analysis workspace",
        )
        self.refresh_btn = QPushButton("Refresh")
        self.refresh_btn.clicked.connect(self.refresh)
        header.add_action(self.refresh_btn)
        root.addWidget(header)

        self.status_banner = NoticeBanner(
            "Core analysis runs locally without internet access or external tools. "
            "No system changes are applied without explicit confirmation.",
            kind="ok",
        )
        root.addWidget(self.status_banner)

        # --- Workspace counts ---------------------------------------- #
        metrics_row = QGridLayout()
        metrics_row.setSpacing(10)
        self.tile_evidence = MetricTile("Evidence files", "0")
        self.tile_events = MetricTile("Log events", "0")
        self.tile_findings = MetricTile("Findings", "0")
        self.tile_pcaps = MetricTile("PCAP captures", "0")
        self.tile_indicators = MetricTile("Local IOCs & relays", "0")
        self.tile_matches = MetricTile("Intel matches", "0")

        tiles = [
            self.tile_evidence,
            self.tile_events,
            self.tile_findings,
            self.tile_pcaps,
            self.tile_indicators,
            self.tile_matches,
        ]
        for idx, tile in enumerate(tiles):
            metrics_row.addWidget(tile, 0, idx)
        root.addLayout(metrics_row)

        # --- Quick actions + Tool readiness -------------------------- #
        body = QHBoxLayout()
        body.setSpacing(14)

        actions_box = QGroupBox("Quick actions")
        actions_layout = QVBoxLayout(actions_box)
        actions_layout.setSpacing(8)
        for label, key in _QUICK_NAV:
            btn = QPushButton(label)
            btn.setCursor(Qt.PointingHandCursor)
            btn.clicked.connect(lambda _checked=False, k=key: self.navigate_requested.emit(k))
            actions_layout.addWidget(btn)
        actions_layout.addStretch(1)
        body.addWidget(actions_box, stretch=1)

        tools_box = QGroupBox("Optional CLI tool readiness")
        tools_layout = QVBoxLayout(tools_box)
        self.tools_table = QTableWidget(0, 3)
        self.tools_table.setHorizontalHeaderLabels(["Tool", "Status", "Version"])
        self.tools_table.verticalHeader().setVisible(False)
        self.tools_table.setEditTriggers(QTableWidget.NoEditTriggers)
        self.tools_table.setSelectionMode(QTableWidget.NoSelection)
        self.tools_table.setAlternatingRowColors(True)
        hdr = self.tools_table.horizontalHeader()
        hdr.setSectionResizeMode(0, QHeaderView.ResizeToContents)
        hdr.setSectionResizeMode(1, QHeaderView.ResizeToContents)
        hdr.setSectionResizeMode(2, QHeaderView.Stretch)
        tools_layout.addWidget(self.tools_table)

        tools_hint = QLabel(
            "Missing tools only disable their optional adapter — built-in parsers work standalone."
        )
        tools_hint.setWordWrap(True)
        tools_hint.setObjectName("pageSubtitle")
        tools_layout.addWidget(tools_hint)
        body.addWidget(tools_box, stretch=2)

        root.addLayout(body, stretch=1)

    def set_db_path(self, db_path: Path) -> None:
        self._db_path = db_path
        self.refresh()

    def refresh(self) -> None:
        """Reload workspace counts and tool availability on demand."""
        self._refresh_counts()
        self._refresh_tools()

    def _refresh_counts(self) -> None:
        counts = {
            "evidence": 0,
            "events": 0,
            "findings": 0,
            "pcap_captures": 0,
            "tor_relays": 0,
            "ioc_indicators": 0,
            "ioc_matches": 0,
        }
        if self._db_path and Path(self._db_path).exists():
            try:
                with get_connection(Path(self._db_path)) as conn:
                    for table in counts:
                        row = conn.execute(f"SELECT COUNT(*) AS n FROM {table}").fetchone()
                        counts[table] = int(row["n"]) if row else 0
            except Exception:
                log.debug("Dashboard could not read all tables from %s", self._db_path, exc_info=True)

        self.tile_evidence.set_value(counts["evidence"])
        self.tile_events.set_value(counts["events"])
        self.tile_findings.set_value(counts["findings"])
        self.tile_pcaps.set_value(counts["pcap_captures"])
        self.tile_indicators.set_value(counts["ioc_indicators"] + counts["tor_relays"])
        self.tile_matches.set_value(counts["ioc_matches"])

    def _refresh_tools(self) -> None:
        registry = build_adapter_registry()
        adapters = registry.list_adapters()
        self.tools_table.setRowCount(len(adapters))
        for row, adapter in enumerate(adapters):
            info = adapter.info
            status_text = "Available" if info.available else "Not installed"
            version_text = info.version or ("—" if not info.available else "Installed")
            self.tools_table.setItem(row, 0, QTableWidgetItem(info.executable))
            self.tools_table.setItem(row, 1, QTableWidgetItem(status_text))
            self.tools_table.setItem(row, 2, QTableWidgetItem(version_text))
