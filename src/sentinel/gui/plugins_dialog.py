"""Lists the plugin descriptions found on this computer."""

from __future__ import annotations

from pathlib import Path
from typing import Optional

from PySide6.QtWidgets import QDialog, QHBoxLayout, QLabel, QMessageBox, QPushButton, QTableWidgetItem, QVBoxLayout, QWidget

from sentinel.gui.widgets import NoticeBanner, make_table
from sentinel.modules.plugins import discover_plugins, user_plugins_dir


class PluginsDialog(QDialog):
    """Shows plugins and lets the user approve them."""

    def __init__(self, plugins_dir: Optional[Path] = None, parent: Optional[QWidget] = None):
        super().__init__(parent)
        self._plugins_dir = plugins_dir or user_plugins_dir()
        self.setWindowTitle("Plugins")
        self.resize(760, 420)
        layout = QVBoxLayout(self)
        layout.addWidget(
            NoticeBanner(
                "SENTINEL only lists plugins and never runs their code. "
                "Plugins that ask for system, network, or administrator access need your approval.",
                kind="info",
            )
        )
        self.errors_label = QLabel("")
        self.errors_label.setObjectName("pageSubtitle")
        self.errors_label.setWordWrap(True)
        layout.addWidget(self.errors_label)
        self.table = make_table(["Plugin", "Version", "Platforms", "Permissions", "Third-party", "Status"], stretch=3)
        layout.addWidget(self.table, stretch=1)
        self.empty_label = QLabel(f"No plugins found in {self._plugins_dir}. SENTINEL works without them.")
        self.empty_label.setObjectName("pageSubtitle")
        self.empty_label.setWordWrap(True)
        layout.addWidget(self.empty_label)
        bar = QHBoxLayout()
        rescan = QPushButton("Search again")
        rescan.clicked.connect(self.rescan)
        self.enable_btn = QPushButton("Enable selected")
        self.enable_btn.clicked.connect(self._enable_selected)
        close = QPushButton("Close")
        close.clicked.connect(self.accept)
        bar.addWidget(rescan)
        bar.addWidget(self.enable_btn)
        bar.addStretch(1)
        bar.addWidget(close)
        layout.addLayout(bar)
        self.rescan()

    def rescan(self) -> None:
        """Read the plugin folder again."""
        found = discover_plugins(self._plugins_dir)
        self._registry = found.registry
        self.errors_label.setText("Problems: " + "; ".join(found.errors[:4]) if found.errors else "")
        self.errors_label.setVisible(bool(found.errors))
        self._show()

    def _show(self) -> None:
        plugins = self._registry.list_plugins()
        self.table.setRowCount(len(plugins))
        self.empty_label.setVisible(not plugins)
        self.enable_btn.setEnabled(bool(plugins))
        for r, info in enumerate(plugins):
            m = info.manifest
            values = (
                m.plugin_id, m.version, ", ".join(m.supported_platforms), ", ".join(m.required_permissions) or "none",
                "Yes" if m.is_third_party else "No", "Enabled" if info.enabled else "Disabled",
            )
            for c, value in enumerate(values):
                self.table.setItem(r, c, QTableWidgetItem(value))

    def _enable_selected(self) -> None:
        row = self.table.currentRow()
        info = self._registry.get_plugin(self.table.item(row, 0).text()) if row >= 0 else None
        if info is None:
            return
        plugin_id, approved = info.manifest.plugin_id, True
        if self._registry.requires_user_approval(info.manifest):
            approved = QMessageBox.question(
                self, "Approve plugin permissions",
                f"Plugin '{plugin_id}' asks for: {', '.join(info.manifest.required_permissions)}.\n\nEnable it?",
                QMessageBox.Yes | QMessageBox.No, QMessageBox.No,
            ) == QMessageBox.Yes
        self._registry.enable_plugin(plugin_id, user_approved=approved)
        self._show()
