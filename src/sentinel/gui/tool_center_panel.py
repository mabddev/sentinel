"""Tool Center GUI panel for SENTINEL.

Displays availability, version, and capabilities for registered CLI tool
adapters (Hashcat, Nmap, TShark), previews exact argument lists (no shell
interpolation), and runs adapters asynchronously via :class:`JobManager`.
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
from sentinel.modules.adapters.base import AdapterResult
from sentinel.modules.adapters.registry import build_default_registry


class ToolCenterPanel(QWidget):
    """Inspect and safely orchestrate installed optional CLI tools."""

    def __init__(self, job_manager: Optional[JobManager] = None, parent=None):
        super().__init__(parent)
        self._job_manager = job_manager or JobManager(max_concurrent=2, parent=self)
        self._registry = build_default_registry()
        self._active_job_id: Optional[str] = None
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
        self.tools_table.setMaximumHeight(130)
        self.tools_table.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeToContents)
        self.tools_table.horizontalHeader().setSectionResizeMode(1, QHeaderView.ResizeToContents)
        self.tools_table.horizontalHeader().setStretchLastSection(True)
        root.addWidget(self.tools_table)

        # Adapter execution form
        run_box = QGroupBox("Run adapter")
        form = QFormLayout(run_box)
        form.setFieldGrowthPolicy(QFormLayout.ExpandingFieldsGrow)

        self.adapter_combo = QComboBox()
        self.adapter_combo.addItem("nmap — Network scanner (requires auth & scope)", "nmap")
        self.adapter_combo.addItem("tshark — Packet capture analyzer", "tshark")
        self.adapter_combo.addItem("hashcat — Password hash auditor (requires auth)", "hashcat")
        self.adapter_combo.currentIndexChanged.connect(self._update_form_visibility)
        form.addRow("Adapter:", self.adapter_combo)

        self.target_edit = QLineEdit()
        self.target_edit.setPlaceholderText("Target host/CIDR (nmap) or capture file (tshark)")
        self.target_edit.textChanged.connect(self._update_cmd_preview)
        self.browse_target_btn = QPushButton("Browse…")
        self.browse_target_btn.clicked.connect(self._browse_primary)
        t_row = QHBoxLayout()
        t_row.addWidget(self.target_edit, stretch=1)
        t_row.addWidget(self.browse_target_btn)
        form.addRow("Target / input file:", t_row)

        self.secondary_edit = QLineEdit()
        self.secondary_edit.setPlaceholderText("Scope e.g. owned-assets (nmap), display filter (tshark), or wordlist (hashcat)")
        self.secondary_edit.textChanged.connect(self._update_cmd_preview)
        form.addRow("Scope / filter / wordlist:", self.secondary_edit)

        self.timeout_spin = QSpinBox()
        self.timeout_spin.setRange(5, 3600)
        self.timeout_spin.setValue(60)
        self.timeout_spin.setSuffix(" s")
        form.addRow("Timeout:", self.timeout_spin)

        self.auth_cb = QCheckBox("I confirm I am explicitly authorized for this target/input")
        form.addRow(self.auth_cb)

        self.cmd_preview = QLineEdit()
        self.cmd_preview.setReadOnly(True)
        self.cmd_preview.setFont(make_mono_font())
        form.addRow("Command preview:", self.cmd_preview)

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

        self._update_form_visibility()

    def refresh_tools(self) -> None:
        self._registry = build_default_registry()
        adapters = self._registry.list_adapters()
        self.tools_table.setRowCount(len(adapters))
        for r, adapter in enumerate(adapters):
            info = adapter.info
            self.tools_table.setItem(r, 0, QTableWidgetItem(info.executable))
            self.tools_table.setItem(r, 1, QTableWidgetItem("Available" if info.available else "Unavailable"))
            self.tools_table.setItem(r, 2, QTableWidgetItem(info.version or "—"))
            self.tools_table.setItem(r, 3, QTableWidgetItem(", ".join(info.capabilities)))
            self.tools_table.setItem(r, 4, QTableWidgetItem(info.error or "Ready"))
        self._update_form_visibility()

    def _update_form_visibility(self) -> None:
        key = self.adapter_combo.currentData()
        adapter = self._registry.get_adapter(key)
        self.run_btn.setEnabled(bool(adapter and adapter.is_available()))
        self._update_cmd_preview()

    def _browse_primary(self) -> None:
        path, _ = QFileDialog.getOpenFileName(self, "Select input file", "", "All files (*)")
        if path:
            self.target_edit.setText(path)

    def _build_config(self) -> dict:
        key = self.adapter_combo.currentData()
        primary = self.target_edit.text().strip()
        secondary = self.secondary_edit.text().strip()
        auth = self.auth_cb.isChecked()
        if key == "nmap":
            return {"target": primary, "scope": secondary, "authorized": auth}
        if key == "tshark":
            cfg = {"capture_file": primary}
            if secondary:
                cfg["read_filter"] = secondary
            return cfg
        return {"hash_file": primary, "wordlist": secondary, "authorized": auth}

    def _update_cmd_preview(self) -> None:
        key = self.adapter_combo.currentData()
        adapter = self._registry.get_adapter(key)
        if not adapter:
            self.cmd_preview.clear()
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
        self._update_form_visibility()
        self.cancel_btn.setEnabled(False)
        self.run_status.setText(f"{result.adapter_name}: {result.status.value} (exit {result.exit_code})")
        self.findings_out.setPlainText(json.dumps(result.findings, indent=2, default=str))
        self.raw_out.setPlainText(result.raw_output or result.error or "")

    def _on_job_failed(self, job_id: str, error: str) -> None:
        if job_id != self._active_job_id:
            return
        self._active_job_id = None
        self._update_form_visibility()
        self.cancel_btn.setEnabled(False)
        self.run_status.setText("Failed")
        self.raw_out.setPlainText(error)

    def _on_job_cancelled(self, job_id: str) -> None:
        if job_id != self._active_job_id:
            return
        self._active_job_id = None
        self._update_form_visibility()
        self.cancel_btn.setEnabled(False)
        self.run_status.setText("Cancelled")
