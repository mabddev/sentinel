"""Main application window for SENTINEL.

A native desktop shell with a navigation sidebar and a stacked content area.
No browser engine is used; everything is standard PySide6 widgets.
"""

from __future__ import annotations

from pathlib import Path

from PySide6.QtCore import Qt, QSize
from PySide6.QtWidgets import (
    QFrame,
    QHBoxLayout,
    QLabel,
    QListWidget,
    QListWidgetItem,
    QMainWindow,
    QStackedWidget,
    QVBoxLayout,
    QWidget,
)

from sentinel import __version__
from sentinel.core.database import default_db_path
from sentinel.core.logging import get_logger
from sentinel.gui.dashboard import Dashboard
from sentinel.gui.logs.log_viewer import LogViewer
from sentinel.gui.settings import SettingsPanel

log = get_logger(__name__)

# Navigation entries: (display name, object name used to identify the page)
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
    """Left-hand navigation sidebar."""

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setFrameShape(QFrame.StyledPanel)
        self.setFixedWidth(220)
        self.setObjectName("sidebar")

        layout = QVBoxLayout(self)
        layout.setContentsMargins(8, 16, 8, 16)
        layout.setSpacing(4)

        brand = QLabel("SENTINEL")
        brand.setStyleSheet("font-size: 18px; font-weight: bold;")
        brand.setAlignment(Qt.AlignHCenter)
        layout.addWidget(brand)
        layout.addSpacing(16)

        self.list = QListWidget()
        self.list.setFocusPolicy(Qt.NoFocus)
        self.list.setUniformItemSizes(True)
        for label, _key in NAV_ITEMS:
            item = QListWidgetItem(label)
            item.setData(Qt.UserRole, _key)
            self.list.addItem(item)
        self.list.setCurrentRow(0)
        layout.addWidget(self.list)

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
    """Top-level application window.

    Comprises a sidebar navigation and a stacked content area.  Placeholder
    pages are shown for features not yet implemented (Milestones 2+).
    """

    def __init__(self, config, parent=None):
        super().__init__(parent)
        self._config = config
        self.setWindowTitle("SENTINEL")
        self.resize(1000, 700)
        self._setup_ui()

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

        # --- Pages -------------------------------------------------- #
        self._pages: dict[str, QWidget] = {}

        # Dashboard (real)
        self.dashboard = Dashboard()
        self._add_page("dashboard", self.dashboard)

        # Log Analyzer (real)
        configured_db = self._config.settings.database_path if self._config else ""
        db_path = Path(configured_db) if configured_db else default_db_path()
        self.log_viewer = LogViewer(db_path)
        self._add_page("logs", self.log_viewer)

        # Settings (real)
        self.settings_panel = SettingsPanel(self._config)
        self._add_page("settings", self.settings_panel)

        # Placeholders for unimplemented modules
        for _label, key in NAV_ITEMS:
            if key in self._pages:
                continue
            self._add_page(key, self._placeholder_page(key))

        # Wire navigation
        self.sidebar.list.currentRowChanged.connect(self._on_nav_changed)
        self._on_nav_changed(0)

    def _add_page(self, key: str, widget: QWidget) -> None:
        self._pages[key] = widget
        self.stack.addWidget(widget)

    def _placeholder_page(self, key: str) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setAlignment(Qt.AlignCenter)
        label = QLabel(f"{key.replace('_', ' ').title()} — coming in a future milestone")
        label.setStyleSheet("font-size: 16px; color: #666;")
        layout.addWidget(label)
        return page

    def _on_nav_changed(self, row: int) -> None:
        item = self.sidebar.list.item(row)
        if item is None:
            return
        key = item.data(Qt.UserRole)
        widget = self._pages.get(key)
        if widget is not None:
            self.stack.setCurrentWidget(widget)
        log.debug("Navigated to %s", key)

