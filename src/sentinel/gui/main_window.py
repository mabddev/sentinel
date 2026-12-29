"""Main application window for SENTINEL.

A native desktop shell with a navigation sidebar, stacked module workspace,
and status bar.  No browser engine is used; everything is standard PySide6
widgets styled by :mod:`sentinel.gui.theme`.
"""

from __future__ import annotations

from pathlib import Path
from typing import Optional

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QFrame,
    QHBoxLayout,
    QLabel,
    QListWidget,
    QListWidgetItem,
    QMainWindow,
    QStackedWidget,
    QStatusBar,
    QVBoxLayout,
    QWidget,
)

from sentinel import __version__
from sentinel.core.database import default_db_path
from sentinel.core.job_manager import JobManager
from sentinel.core.logging import get_logger
from sentinel.gui.ai_panel import AIAssistantPanel
from sentinel.gui.config_builder_panel import ConfigBuilderPanel
from sentinel.gui.dashboard import Dashboard
from sentinel.gui.hash_panel import HashPanel
from sentinel.gui.investigations_panel import InvestigationsPanel
from sentinel.gui.logs.log_viewer import LogViewer
from sentinel.gui.network_panel import NetworkPanel
from sentinel.gui.settings import SettingsPanel
from sentinel.gui.theme import apply_theme
from sentinel.gui.threat_intel_panel import ThreatIntelPanel
from sentinel.gui.tool_center_panel import ToolCenterPanel

log = get_logger(__name__)

# Navigation entries: (display name, object key used to identify the page)
NAV_ITEMS = [
    ("Dashboard", "dashboard"),
    ("Investigations", "investigations"),
    ("Log Analyzer", "logs"),
    ("Network Forensics", "network"),
    ("Hash Intelligence", "hashes"),
    ("Threat Intelligence", "intelligence"),
    ("Configuration Builder", "config"),
    ("Tool Center", "tools"),
    ("AI Assistant", "ai"),
    ("Settings", "settings"),
]


class Sidebar(QFrame):
    """Left-hand navigation sidebar with brand header and offline status footer."""

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setFrameShape(QFrame.StyledPanel)
        self.setFixedWidth(220)
        self.setObjectName("sidebar")

        layout = QVBoxLayout(self)
        layout.setContentsMargins(10, 18, 10, 14)
        layout.setSpacing(4)

        brand = QLabel("SENTINEL")
        brand.setObjectName("brandTitle")
        brand.setAlignment(Qt.AlignHCenter)
        layout.addWidget(brand)

        meta = QLabel(f"v{__version__} · Offline-first")
        meta.setObjectName("brandMeta")
        meta.setAlignment(Qt.AlignHCenter)
        layout.addWidget(meta)
        layout.addSpacing(14)

        self.list = QListWidget()
        self.list.setFocusPolicy(Qt.NoFocus)
        self.list.setUniformItemSizes(True)
        for label, key in NAV_ITEMS:
            item = QListWidgetItem(label)
            item.setData(Qt.UserRole, key)
            self.list.addItem(item)
        self.list.setCurrentRow(0)
        layout.addWidget(self.list, stretch=1)

        footer = QLabel("Safe-by-default · Local DB")
        footer.setObjectName("brandMeta")
        footer.setAlignment(Qt.AlignHCenter)
        layout.addWidget(footer)

    def current_key(self) -> str:
        item = self.list.currentItem()
        if item is None:
            return "dashboard"
        return item.data(Qt.UserRole)

    def set_current_key(self, key: str) -> None:
        for i in range(self.list.count()):
            item = self.list.item(i)
            if item.data(Qt.UserRole) == key:
                self.list.setCurrentRow(i)
                return


class MainWindow(QMainWindow):
    """Top-level application window hosting all SENTINEL modules."""

    def __init__(self, config, job_manager: Optional[JobManager] = None, parent=None):
        super().__init__(parent)
        self._config = config
        self.job_manager = job_manager or JobManager(
            max_concurrent=config.settings.max_concurrent_jobs if config else 4,
            parent=self,
        )
        self.setWindowTitle("SENTINEL")
        self.resize(1140, 740)
        self.setMinimumSize(860, 560)
        self._setup_ui()
        apply_theme(config.settings.theme if config else "system")

    def _effective_db_path(self) -> Path:
        configured_db = self._config.settings.database_path if self._config else ""
        return Path(configured_db) if configured_db else default_db_path()

    def _setup_ui(self) -> None:
        central = QWidget()
        self.setCentralWidget(central)
        root = QHBoxLayout(central)
        root.setContentsMargins(0, 0, 0, 0)
        root.setSpacing(0)

        self.sidebar = Sidebar()
        root.addWidget(self.sidebar)

        self.stack = QStackedWidget()
        root.addWidget(self.stack, stretch=1)

        db_path = self._effective_db_path()
        self._pages: dict[str, QWidget] = {}

        # Real implemented panels for every navigation item
        self.dashboard = Dashboard(db_path)
        self.investigations_panel = InvestigationsPanel(db_path)
        self.log_viewer = LogViewer(db_path, job_manager=self.job_manager)
        self.network_panel = NetworkPanel(db_path, job_manager=self.job_manager)
        self.hash_panel = HashPanel(job_manager=self.job_manager)
        self.threat_intel_panel = ThreatIntelPanel(db_path, job_manager=self.job_manager)
        self.config_builder_panel = ConfigBuilderPanel()
        self.tool_center_panel = ToolCenterPanel(job_manager=self.job_manager)
        self.ai_panel = AIAssistantPanel(job_manager=self.job_manager)
        self.settings_panel = SettingsPanel(self._config)

        self._add_page("dashboard", self.dashboard)
        self._add_page("investigations", self.investigations_panel)
        self._add_page("logs", self.log_viewer)
        self._add_page("network", self.network_panel)
        self._add_page("hashes", self.hash_panel)
        self._add_page("intelligence", self.threat_intel_panel)
        self._add_page("config", self.config_builder_panel)
        self._add_page("tools", self.tool_center_panel)
        self._add_page("ai", self.ai_panel)
        self._add_page("settings", self.settings_panel)

        # Wire cross-panel updates (on-demand, zero polling)
        self.dashboard.navigate_requested.connect(self.sidebar.set_current_key)
        self.log_viewer.data_changed.connect(self._on_data_changed)
        self.network_panel.data_changed.connect(self._on_data_changed)
        self.threat_intel_panel.data_changed.connect(self._on_data_changed)
        self.settings_panel.settings_changed.connect(self._on_settings_changed)

        # Status bar
        status_bar = QStatusBar()
        self.setStatusBar(status_bar)
        self.status_label = QLabel(f"Ready · DB: {db_path.name}")
        status_bar.addWidget(self.status_label, stretch=1)
        self.mode_label = QLabel("Offline-first · Safe-by-default")
        status_bar.addPermanentWidget(self.mode_label)

        # Wire navigation
        self.sidebar.list.currentRowChanged.connect(self._on_nav_changed)
        self._on_nav_changed(0)

    def _add_page(self, key: str, widget: QWidget) -> None:
        self._pages[key] = widget
        self.stack.addWidget(widget)

    def _on_data_changed(self) -> None:
        self.dashboard.refresh()
        self.investigations_panel.refresh()

    def _on_settings_changed(self) -> None:
        apply_theme(self._config.settings.theme)
        db_path = self._effective_db_path()
        self.dashboard.set_db_path(db_path)
        self.log_viewer.set_db_path(db_path)
        self.network_panel.set_db_path(db_path)
        self.threat_intel_panel.set_db_path(db_path)
        self.investigations_panel.set_db_path(db_path)
        self.status_label.setText(f"Settings applied · DB: {db_path.name}")

    def _on_nav_changed(self, row: int) -> None:
        item = self.sidebar.list.item(row)
        if item is None:
            return
        key = item.data(Qt.UserRole)
        widget = self._pages.get(key)
        if widget is not None:
            self.stack.setCurrentWidget(widget)
        self.status_label.setText(f"{item.text()} · DB: {self._effective_db_path().name}")
        log.debug("Navigated to %s", key)
