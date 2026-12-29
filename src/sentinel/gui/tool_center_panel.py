"""Tool Center GUI panel for SENTINEL.

Displays availability, version, and capabilities for all registered CLI tool
adapters, generates validated forms from each adapter's declarative field
specification, previews exact argument lists (no shell interpolation), and
runs adapters asynchronously via :class:`JobManager`.
"""

from __future__ import annotations

import json
import shlex
from typing import Optional

from PySide6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QFileDialog,
    QFormLayout,
    QGroupBox,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QMessageBox,
    QPlainTextEdit,
    QPushButton,
    QSpinBox,
    QTableWidget,
    QTableWidgetItem,
    QTabWidget,
    QVBoxLayout,
    QWidget,
)

from sentinel.core.job_manager import JobManager
from sentinel.gui.theme import make_mono_font
from sentinel.gui.widgets import NoticeBanner, PageHeader
from sentinel.modules.adapters.base import AdapterField, AdapterResult
from sentinel.modules.adapters.registry import build_default_registry, get_cached_registry

_FILE_FILTERS = "All files (*)"


class ToolCenterPanel(QWidget):
    """Inspect and safely orchestrate installed optional CLI tools."""

    def __init__(self, job_manager: Optional[JobManager] = None, parent=None):
        super().__init__(parent)
        self._job_manager = job_manager or JobManager(max_concurrent=2, parent=self)
        self._registry = get_cached_registry()
        self._active_job_id: Optional[str] = None
        self._field_widgets: dict[str, QWidget] = {}
        self._job_manager.job_completed.connect(self._on_job_completed)
        self._job_manager.job_failed.connect(self._on_job_failed)
        self._job_manager.job_cancelled.connect(self._on_job_cancelled)
        self._setup_ui()
        self.refresh_tools()

    def _setup_ui(self) -> None:
        root = QVBoxLayout(self)
        root.setContentsMargins(20, 18, 20, 16)
        root.setSpacing(10)

        header = PageHeader(
            "Tool Center",
            "Detect installed CLI tools and run controlled adapters without shell interpolation.",
        )
        self.refresh_btn = QPushButton("Re-scan tools")
        self.refresh_btn.clicked.connect(self.refresh_tools)
        header.add_action(self.refresh_btn)
        root.addWidget(header)

        self.banner = NoticeBanner(
            "All adapters pass explicit argument lists to subprocess (no shell). "
            "Active scanning and hash auditing require explicit authorization.",
            kind="info",
        )
        root.addWidget(self.banner)

        # Tool availability table
        self.tools_table = QTableWidget(0, 5)
        self.tools_table.setHorizontalHeaderLabels(["Tool", "Status", "Version", "Capabilities", "Notes"])
        self.tools_table.verticalHeader().setVisible(False)
        self.tools_table.setEditTriggers(QTableWidget.NoEditTriggers)
        self.tools_table.setAlternatingRowColors(True)
        self.tools_table.setMaximumHeight(150)
        self.tools_table.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeToContents)
        self.tools_table.horizontalHeader().setSectionResizeMode(1, QHeaderView.ResizeToContents)
        self.tools_table.horizontalHeader().setStretchLastSection(True)
        root.addWidget(self.tools_table)

        # Adapter execution form
        run_box = QGroupBox("Run adapter")
        self.form = QFormLayout(run_box)
        self.form.setFieldGrowthPolicy(QFormLayout.ExpandingFieldsGrow)

        self.adapter_combo = QComboBox()
        self.adapter_combo.currentIndexChanged.connect(self._rebuild_fields)
        self.form.addRow("Adapter:", self.adapter_combo)

        root.addWidget(run_box)

        btn_row = QHBoxLayout()
        self.run_status = QLabel("Idle")
        self.run_status.setObjectName("pageSubtitle")
        btn_row.addWidget(self.run_status)
        btn_row.addStretch(1)
        self.cancel_btn = QPushButton("Cancel")
        self.cancel_btn.setEnabled(False)
        self.cancel_btn.clicked.connect(self._cancel_run)
        self.run_btn = QPushButton("Run adapter")
        self.run_btn.setObjectName("dangerButton")
        self.run_btn.clicked.connect(self._start_run)
        btn_row.addWidget(self.cancel_btn)
        btn_row.addWidget(self.run_btn)
        root.addLayout(btn_row)

        self.output_tabs = QTabWidget()
        self.findings_out = QPlainTextEdit()
        self.findings_out.setReadOnly(True)
        self.findings_out.setFont(make_mono_font())
        self.findings_out.setPlaceholderText("Parsed findings JSON will appear here.")
        self.output_tabs.addTab(self.findings_out, "Parsed findings")

        self.raw_out = QPlainTextEdit()
        self.raw_out.setReadOnly(True)
        self.raw_out.setFont(make_mono_font())
        self.raw_out.setPlaceholderText("Raw stdout / stderr will appear here.")
        self.output_tabs.addTab(self.raw_out, "Raw output")
        root.addWidget(self.output_tabs, stretch=1)

    # ------------------------------------------------------------------ #
    # Tool discovery
    # ------------------------------------------------------------------ #
    def refresh_tools(self) -> None:
        previous = self.adapter_combo.currentData()
        self._registry = build_default_registry()
        adapters = sorted(
            self._registry.list_adapters(),
            key=lambda a: (not a.is_available(), a.display_name.lower()),
        )
        self.tools_table.setRowCount(len(adapters))
        for r, adapter in enumerate(adapters):
            info = adapter.info
            self.tools_table.setItem(r, 0, QTableWidgetItem(f"{adapter.display_name} ({info.executable})"))
            self.tools_table.setItem(r, 1, QTableWidgetItem("Available" if info.available else "Unavailable"))
            self.tools_table.setItem(r, 2, QTableWidgetItem(info.version or "—"))
            self.tools_table.setItem(r, 3, QTableWidgetItem(", ".join(info.capabilities)))
            self.tools_table.setItem(r, 4, QTableWidgetItem(info.error or adapter.description))

        self.adapter_combo.blockSignals(True)
        self.adapter_combo.clear()
        for adapter in adapters:
            state = "available" if adapter.is_available() else "not installed"
            self.adapter_combo.addItem(
                f"{adapter.display_name} ({adapter.executable_name}) — {adapter.description} [{state}]",
                adapter.executable_name,
            )
        self.adapter_combo.blockSignals(False)
        idx = self.adapter_combo.findData(previous)
        if idx >= 0:
            self.adapter_combo.setCurrentIndex(idx)
        else:
            self.adapter_combo.setCurrentIndex(0)
        self._rebuild_fields()

    # ------------------------------------------------------------------ #
    # Dynamic per-adapter forms
    # ------------------------------------------------------------------ #
    def _rebuild_fields(self) -> None:
        while self.form.rowCount() > 1:
            self.form.removeRow(self.form.rowCount() - 1)
        self._field_widgets.clear()

        key = self.adapter_combo.currentData()
        adapter = self._registry.get_adapter(key)
        if adapter is None:
            return

        for field in adapter.fields:
            self._add_field_row(field)

        if adapter.requires_authorization:
            self.auth_cb = QCheckBox("I confirm I am explicitly authorized for this target/input")
            self.form.addRow(self.auth_cb)
            self.auth_cb.toggled.connect(self._update_cmd_preview)
        else:
            self.auth_cb = QCheckBox("")
            self.auth_cb.setVisible(False)

        self.timeout_spin = QSpinBox()
        self.timeout_spin.setRange(5, 3600)
        self.timeout_spin.setValue(60)
        self.timeout_spin.setSuffix(" s")
        self.form.addRow("Timeout:", self.timeout_spin)

        self.cmd_preview = QLineEdit()
        self.cmd_preview.setReadOnly(True)
        self.cmd_preview.setFont(make_mono_font())
        self.form.addRow("Command preview:", self.cmd_preview)

        self.run_btn.setEnabled(adapter.is_available())
        self.run_status.setText(
            f"Selected: {adapter.display_name} — "
            f"{'ready' if adapter.is_available() else 'tool not installed'}"
        )
        self._update_cmd_preview()

    def _add_field_row(self, field: AdapterField) -> None:
        if field.kind == "integer":
            widget = QSpinBox()
            lo = field.minimum if field.minimum is not None else 0
            hi = field.maximum if field.maximum is not None else 100000
            widget.setRange(lo, hi)
            if field.default and field.default.isdigit():
                widget.setValue(int(field.default))
            widget.valueChanged.connect(self._update_cmd_preview)
            self.form.addRow(field.label + ":", widget)
        elif field.kind == "choice":
            widget = QComboBox()
            widget.addItems(list(field.choices))
            if field.default in field.choices:
                widget.setCurrentText(field.default)
            widget.currentTextChanged.connect(self._update_cmd_preview)
            self.form.addRow(field.label + ":", widget)
        else:
            widget = QLineEdit()
            widget.setPlaceholderText(field.placeholder)
            if field.default:
                widget.setText(field.default)
            widget.textChanged.connect(self._update_cmd_preview)
            if field.kind == "file":
                browse = QPushButton("Browse…")
                browse.clicked.connect(lambda _=False, w=widget: self._browse_field(w))
                row = QHBoxLayout()
                row.setContentsMargins(0, 0, 0, 0)
                row.addWidget(widget, stretch=1)
                row.addWidget(browse)
                self.form.addRow(field.label + ":", row)
            else:
                self.form.addRow(field.label + ":", widget)
            if field.help_text:
                widget.setToolTip(field.help_text)
        self._field_widgets[field.key] = widget

    def _browse_field(self, line_edit: QLineEdit) -> None:
        path, _ = QFileDialog.getOpenFileName(self, "Select input file", "", _FILE_FILTERS)
        if path:
            line_edit.setText(path)

    def _build_config(self) -> dict:
        key = self.adapter_combo.currentData()
        adapter = self._registry.get_adapter(key)
        cfg: dict = {"authorized": bool(self.auth_cb.isChecked())}
        if adapter is None:
            return cfg
        for field in adapter.fields:
            widget = self._field_widgets.get(field.key)
            if widget is None:
                continue
            if field.kind == "integer":
                cfg[field.key] = int(widget.value())
            elif field.kind == "choice":
                cfg[field.key] = widget.currentText()
            else:
                cfg[field.key] = widget.text().strip()
        return cfg

    def _update_cmd_preview(self) -> None:
        key = self.adapter_combo.currentData()
        adapter = self._registry.get_adapter(key)
        if not adapter or not hasattr(self, "cmd_preview"):
            return
        try:
            argv = adapter.build_arguments(self._build_config())
            self.cmd_preview.setText(" ".join(shlex.quote(a) for a in argv))
        except Exception:
            self.cmd_preview.setText("(enter required fields to preview command)")

    def _start_run(self) -> None:
        key = self.adapter_combo.currentData()
        adapter = self._registry.get_adapter(key)
        if not adapter or not adapter.is_available():
            QMessageBox.warning(self, "Tool unavailable", f"{key} is not installed on PATH.")
            return
        cfg = self._build_config()
        errors = adapter.validate_config(cfg)
        if errors:
            QMessageBox.warning(self, "Invalid configuration", "\n".join(errors))
            return

        argv = adapter.build_arguments(cfg)
        if adapter.requires_authorization:
            action = (
                f"Adapter: {adapter.display_name}\n"
                f"Command: {' '.join(shlex.quote(a) for a in argv)}\n\n"
                "Only run this against targets and data you are authorized to test."
            )
            reply = QMessageBox.question(
                self,
                "Confirm active tool execution",
                action,
                QMessageBox.Yes | QMessageBox.No,
                QMessageBox.No,
            )
            if reply != QMessageBox.Yes:
                self.run_status.setText("Cancelled before launch")
                return

        timeout = float(self.timeout_spin.value())
        self.run_btn.setEnabled(False)
        self.cancel_btn.setEnabled(True)
        self.run_status.setText(f"Running {key}…")

        def _work(cancel=None):
            return adapter.run(cfg, timeout=timeout, cancel=cancel)

        self._active_job_id = self._job_manager.submit(_work)

    def _cancel_run(self) -> None:
        if self._active_job_id:
            self._job_manager.cancel(self._active_job_id)
            self.run_status.setText("Cancellation requested…")

    def _on_job_completed(self, job_id: str, result: AdapterResult) -> None:
        if job_id != self._active_job_id:
            return
        self._active_job_id = None
        self._rebuild_fields()
        self.cancel_btn.setEnabled(False)
        self.run_status.setText(f"{result.adapter_name}: {result.status.value} (exit {result.exit_code})")
        self.findings_out.setPlainText(json.dumps(result.findings, indent=2, default=str))
        self.raw_out.setPlainText(result.raw_output or result.error or "")

    def _on_job_failed(self, job_id: str, error: str) -> None:
        if job_id != self._active_job_id:
            return
        self._active_job_id = None
        self._rebuild_fields()
        self.cancel_btn.setEnabled(False)
        self.run_status.setText("Failed")
        self.raw_out.setPlainText(error)

    def _on_job_cancelled(self, job_id: str) -> None:
        if job_id != self._active_job_id:
            return
        self._active_job_id = None
        self._rebuild_fields()
        self.cancel_btn.setEnabled(False)
        self.run_status.setText("Cancelled")
