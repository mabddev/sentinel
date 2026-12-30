"""Settings panel for SENTINEL.

Exposes application-wide configuration: low-resource mode, log level,
concurrency, theme, and database path.  Changes are persisted through the
:class:`~sentinel.core.config.ConfigService`.
"""

from __future__ import annotations

import logging

from PySide6.QtCore import Signal
from PySide6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QFileDialog,
    QFormLayout,
    QGroupBox,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QPushButton,
    QSpinBox,
    QVBoxLayout,
    QWidget,
)

from sentinel.core.config import ConfigService
from sentinel.core.errors import explain_error
from sentinel.core.database import default_db_path
from sentinel.core.logging import get_logger, setup_logging
from sentinel.gui.widgets import NoticeBanner, PageHeader

log = get_logger(__name__)


class SettingsPanel(QWidget):
    """A settings form backed by ``ConfigService``.

    Emits ``settings_changed`` whenever the user applies changes.
    """

    settings_changed = Signal()

    def __init__(self, config: ConfigService, parent=None):
        super().__init__(parent)
        self._config = config
        self._setup_ui()
        self._load_from_config()

    def _setup_ui(self) -> None:
        layout = QVBoxLayout(self)
        layout.setSpacing(14)
        layout.setContentsMargins(20, 18, 20, 16)

        layout.addWidget(
            PageHeader(
                "Settings",
                "Configure performance limits, appearance, logging, and local storage.",
            )
        )

        self.notice = NoticeBanner(
            "API keys and credentials are never written to settings.json. "
            "Keys typed into the app are forgotten when it closes; use environment variables to keep them.",
            kind="info",
        )
        layout.addWidget(self.notice)

        # --- Performance group --------------------------------------- #
        perf = QGroupBox("Performance")
        perf_layout = QFormLayout(perf)
        perf_layout.setFieldGrowthPolicy(QFormLayout.ExpandingFieldsGrow)

        self.low_resource_cb = QCheckBox("Low-resource mode")
        self.low_resource_cb.setToolTip(
            "Reduces concurrency, caching, and background work for older hardware."
        )
        perf_layout.addRow(self.low_resource_cb)

        self.max_jobs_spin = QSpinBox()
        self.max_jobs_spin.setRange(1, 16)
        self.max_jobs_spin.setToolTip("Maximum number of concurrent background jobs.")
        perf_layout.addRow("Max concurrent jobs:", self.max_jobs_spin)

        # --- Display group ------------------------------------------- #
        display = QGroupBox("Display and logging")
        display_layout = QFormLayout(display)
        display_layout.setFieldGrowthPolicy(QFormLayout.ExpandingFieldsGrow)

        self.theme_combo = QComboBox()
        self.theme_combo.addItems(["system", "light", "dark"])
        display_layout.addRow("Theme:", self.theme_combo)

        self.log_level_combo = QComboBox()
        self.log_level_combo.addItems(["DEBUG", "INFO", "WARNING", "ERROR"])
        display_layout.addRow("Log level:", self.log_level_combo)

        # --- Detection group ----------------------------------------- #
        detection = QGroupBox("Detection")
        detection_layout = QFormLayout(detection)
        detection_layout.setFieldGrowthPolicy(QFormLayout.ExpandingFieldsGrow)
        self.auto_detect_cb = QCheckBox("Scan logs and captures as soon as they are opened")
        detection_layout.addRow(self.auto_detect_cb)
        self.auto_lists_cb = QCheckBox("Download Tor lists, threat lists, and detection rules")
        self.auto_lists_cb.setToolTip("Gets public lists twice a day and the Sigma and Hayabusa rules once. Nothing about your evidence is sent.")
        detection_layout.addRow(self.auto_lists_cb)
        self.hashes_cb = QCheckBox("Look up unknown programs when this computer is checked")
        self.hashes_cb.setToolTip("Sends only the SHA-1 hash of a file, never the file or its name, to Team Cymru's Malware Hash Registry.")
        detection_layout.addRow(self.hashes_cb)
        self.sensitivity_combo = QComboBox()
        self.sensitivity_combo.addItem("Low: fewer alerts", "low")
        self.sensitivity_combo.addItem("Normal", "normal")
        self.sensitivity_combo.addItem("High: more alerts, more false alarms", "high")
        detection_layout.addRow("Sensitivity:", self.sensitivity_combo)

        # --- Storage group ------------------------------------------- #
        storage = QGroupBox("Storage")
        storage_layout = QFormLayout(storage)
        storage_layout.setFieldGrowthPolicy(QFormLayout.AllNonFixedFieldsGrow)

        db_row = QHBoxLayout()
        self.db_path_edit = QLineEdit()
        self.db_path_edit.setPlaceholderText("Leave empty for platform default")
        self.browse_db_btn = QPushButton("Browse…")
        self.browse_db_btn.clicked.connect(self._browse_db)
        db_row.addWidget(self.db_path_edit, stretch=1)
        db_row.addWidget(self.browse_db_btn)
        storage_layout.addRow("Database path:", db_row)

        self.effective_db_label = QLabel("")
        self.effective_db_label.setObjectName("pageSubtitle")
        self.effective_db_label.setWordWrap(True)
        storage_layout.addRow("Active database:", self.effective_db_label)

        # --- Actions ------------------------------------------------- #
        btn_layout = QHBoxLayout()
        self.feedback_label = QLabel("")
        self.feedback_label.setObjectName("pageSubtitle")
        btn_layout.addWidget(self.feedback_label)
        btn_layout.addStretch(1)

        self.reset_btn = QPushButton("Revert")
        self.reset_btn.clicked.connect(self._load_from_config)
        btn_layout.addWidget(self.reset_btn)

        self.apply_btn = QPushButton("Save changes")
        self.apply_btn.setObjectName("primaryButton")
        self.apply_btn.setDefault(True)
        self.apply_btn.clicked.connect(self._apply)
        btn_layout.addWidget(self.apply_btn)

        layout.addWidget(perf)
        layout.addWidget(display)
        layout.addWidget(detection)
        layout.addWidget(storage)
        layout.addStretch(1)
        layout.addLayout(btn_layout)

    def _browse_db(self) -> None:
        path, _ = QFileDialog.getSaveFileName(
            self,
            "Select SQLite database file",
            self.db_path_edit.text() or str(default_db_path()),
            "SQLite databases (*.db *.sqlite);;All files (*)",
        )
        if path:
            self.db_path_edit.setText(path)

    def _load_from_config(self) -> None:
        s = self._config.settings
        self.low_resource_cb.setChecked(s.low_resource_mode)
        self.max_jobs_spin.setValue(s.max_concurrent_jobs)
        idx = self.theme_combo.findText(s.theme)
        if idx >= 0:
            self.theme_combo.setCurrentIndex(idx)
        idx = self.log_level_combo.findText(s.log_level)
        if idx >= 0:
            self.log_level_combo.setCurrentIndex(idx)
        self.auto_detect_cb.setChecked(s.auto_detect)
        self.auto_lists_cb.setChecked(s.auto_update_lists)
        self.hashes_cb.setChecked(s.look_up_hashes)
        self.sensitivity_combo.setCurrentIndex(max(0, self.sensitivity_combo.findData(s.detection_sensitivity)))
        self.db_path_edit.setText(s.database_path or "")
        effective = s.database_path or str(default_db_path())
        self.effective_db_label.setText(effective)
        self.feedback_label.setText("")

    def _apply(self) -> None:
        s = self._config.settings
        s.low_resource_mode = self.low_resource_cb.isChecked()
        s.max_concurrent_jobs = self.max_jobs_spin.value()
        s.theme = self.theme_combo.currentText()
        s.log_level = self.log_level_combo.currentText()
        s.auto_detect = self.auto_detect_cb.isChecked()
        s.auto_update_lists = self.auto_lists_cb.isChecked()
        s.look_up_hashes = self.hashes_cb.isChecked()
        s.detection_sensitivity = self.sensitivity_combo.currentData()
        s.database_path = self.db_path_edit.text().strip()
        try:
            self._config.save()
            level = getattr(logging, s.log_level.upper(), logging.INFO)
            setup_logging(level=level)
            self.effective_db_label.setText(s.database_path or str(default_db_path()))
            self.feedback_label.setText("Saved changes. Theme and log level applied immediately.")
            log.info("Settings applied")
        except Exception as exc:
            log.exception("Failed to persist settings")
            self.feedback_label.setText(f"Could not save settings. {explain_error(exc)}")
        self.settings_changed.emit()
