"""Settings panel for SENTINEL.

Exposes application-wide configuration: low-resource mode, log level,
concurrency, theme, and database path.  Changes are persisted through the
:class:`~sentinel.core.config.ConfigService`.
"""

from __future__ import annotations

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QFormLayout,
    QGroupBox,
    QHBoxLayout,
    QLabel,
    QPushButton,
    QSpinBox,
    QVBoxLayout,
    QWidget,
)

from sentinel.core.config import AppSettings, ConfigService
from sentinel.core.logging import get_logger

log = get_logger(__name__)


class SettingsPanel(QWidget):
    """A settings form backed by ``ConfigService``.

    Emits ``settings_changed`` whenever the user applies changes.
    """

    from PySide6.QtCore import Signal

    settings_changed = Signal()

    def __init__(self, config: ConfigService, parent=None):
        super().__init__(parent)
        self._config = config
        self._setup_ui()
        self._load_from_config()

    # ------------------------------------------------------------------ #
    # UI
    # ------------------------------------------------------------------ #
    def _setup_ui(self) -> None:
        layout = QVBoxLayout(self)
        layout.setSpacing(16)
        layout.setContentsMargins(20, 20, 20, 20)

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
        display = QGroupBox("Display")
        display_layout = QFormLayout(display)
        display_layout.setFieldGrowthPolicy(QFormLayout.ExpandingFieldsGrow)

        self.theme_combo = QComboBox()
        self.theme_combo.addItems(["system", "light", "dark"])
        display_layout.addRow("Theme:", self.theme_combo)

        self.log_level_combo = QComboBox()
        self.log_level_combo.addItems(["DEBUG", "INFO", "WARNING", "ERROR"])
        display_layout.addRow("Log level:", self.log_level_combo)

        # --- Actions ------------------------------------------------- #
        btn_layout = QHBoxLayout()
        btn_layout.addStretch(1)
        self.apply_btn = QPushButton("Apply")
        self.apply_btn.setDefault(True)
        self.apply_btn.clicked.connect(self._apply)
        btn_layout.addWidget(self.apply_btn)

        layout.addWidget(perf)
        layout.addWidget(display)
        layout.addStretch(1)
        layout.addLayout(btn_layout)

    # ------------------------------------------------------------------ #
    # Data binding
    # ------------------------------------------------------------------ #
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

    def _apply(self) -> None:
        s = self._config.settings
        s.low_resource_mode = self.low_resource_cb.isChecked()
        s.max_concurrent_jobs = self.max_jobs_spin.value()
        s.theme = self.theme_combo.currentText()
        s.log_level = self.log_level_combo.currentText()
        try:
            self._config.save()
            log.info("Settings applied: %s", s)
        except Exception:
            log.exception("Failed to persist settings")
        self.settings_changed.emit()
