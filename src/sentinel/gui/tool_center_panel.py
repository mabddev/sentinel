"""Tool Center: find, configure, and run external command-line tools.

Forms are generated from each adapter's declared fields.  Commands are always
argument lists, never shell strings, and run in the background.
"""

from __future__ import annotations

import hashlib
import json
import os
import shlex
import subprocess
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from PySide6.QtCore import Qt, Signal
from PySide6.QtWidgets import (
    QApplication,
    QCheckBox,
    QComboBox,
    QDialog,
    QFileDialog,
    QFormLayout,
    QHBoxLayout,
    QInputDialog,
    QLabel,
    QLineEdit,
    QMessageBox,
    QPlainTextEdit,
    QPushButton,
    QScrollArea,
    QSpinBox,
    QSplitter,
    QTableWidgetItem,
    QTabWidget,
    QVBoxLayout,
    QWidget,
)

from sentinel.core.config import AppSettings, ConfigService
from sentinel.core.database import get_connection
from sentinel.core.job_manager import JobManager
from sentinel.core.logging import get_logger
from sentinel.gui.custom_tool_dialog import CustomToolDialog
from sentinel.gui.theme import make_mono_font
from sentinel.gui.widgets import NoticeBanner, PageHeader, make_table, severity_item
from sentinel.models.finding import Finding
from sentinel.modules.adapters.base import AdapterField, AdapterResult, AdapterStatus, BaseAdapter
from sentinel.modules.adapters.custom_adapter import CustomAdapter, split_arguments
from sentinel.modules.adapters.registry import (
    AdapterRegistry,
    configure_custom_paths,
    get_cached_registry,
    scan_tools,
    set_cached_registry,
)
from sentinel.modules.detection.service import save_finding

log = get_logger(__name__)

DEFAULT_TIMEOUT = 60
MAX_HISTORY = 50
_STAR = "★"


def display_command(argv: list[str]) -> str:
    """Quote a command the way this system's terminal expects."""
    return subprocess.list2cmdline(argv) if os.name == "nt" else shlex.join(argv)


class ToolCenterPanel(QWidget):
    """Inspect, customize, and run optional command-line tools."""

    data_changed = Signal()
    tools_changed = Signal()

    def __init__(
        self,
        job_manager: Optional[JobManager] = None,
        parent=None,
        *,
        config: Optional[ConfigService] = None,
        db_path: Optional[Path] = None,
    ):
        super().__init__(parent)
        self._job_manager = job_manager or JobManager(max_concurrent=2, parent=self)
        self._config = config
        self._local_settings = AppSettings()  # used when there is no config file
        self._db_path = Path(db_path) if db_path else None
        self._registry: AdapterRegistry = get_cached_registry()
        self._adapter: Optional[BaseAdapter] = None
        self._active_job_id: Optional[str] = None
        self._running_tool = ""
        self._scan_job_id: Optional[str] = None
        self._field_widgets: dict[str, QWidget] = {}
        self._drafts: dict[str, dict] = {}  # unfinished form values, per tool
        self._history: list[tuple[str, BaseAdapter, dict, AdapterResult]] = []
        self._shown: Optional[tuple[str, BaseAdapter, dict, AdapterResult]] = None
        self._running_config: dict = {}
        self._job_manager.job_completed.connect(self._on_job_completed)
        self._job_manager.job_failed.connect(self._on_job_failed)
        self._job_manager.job_cancelled.connect(self._on_job_cancelled)
        self._setup_ui()
        self._load_tools()

    @property
    def _settings(self) -> AppSettings:
        return self._config.settings if self._config else self._local_settings

    def _save_settings(self) -> None:
        if self._config:
            try:
                self._config.save()
            except OSError as exc:
                self.banner.set_notice(f"Could not save settings: {exc}", kind="danger")

    def set_db_path(self, db_path: Path) -> None:
        self._db_path = Path(db_path)

    # ------------------------------------------------------------------ #
    # Layout
    # ------------------------------------------------------------------ #
    def _setup_ui(self) -> None:
        root = QVBoxLayout(self)
        root.setContentsMargins(20, 18, 20, 16)
        root.setSpacing(10)

        header = PageHeader("Tool Center", "Run external security tools and turn their output into findings.")
        self.add_btn = QPushButton("Add tool…")
        self.add_btn.clicked.connect(self._add_custom_tool)
        self.refresh_btn = QPushButton("Re-scan tools")
        self.refresh_btn.clicked.connect(self.refresh_tools)
        header.add_action(self.add_btn)
        header.add_action(self.refresh_btn)
        root.addWidget(header)

        self.banner = NoticeBanner("Only scan systems and files you are authorized to test.", kind="info")
        root.addWidget(self.banner)

        splitter = QSplitter(Qt.Orientation.Horizontal)
        splitter.addWidget(self._build_tool_list())
        splitter.addWidget(self._build_workspace())
        splitter.setStretchFactor(0, 0)
        splitter.setStretchFactor(1, 1)
        splitter.setSizes([310, 610])
        splitter.setChildrenCollapsible(False)
        root.addWidget(splitter, stretch=1)

    def _build_tool_list(self) -> QWidget:
        box = QWidget()
        layout = QVBoxLayout(box)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(6)
        self.search = QLineEdit()
        self.search.setPlaceholderText("Search tools…")
        self.search.setClearButtonEnabled(True)
        self.search.textChanged.connect(self._apply_filter)
        layout.addWidget(self.search)
        self.filter_combo = QComboBox()
        for label, key in (
            ("All tools", "all"), ("Installed", "installed"), ("Not installed", "missing"),
            ("Favorites", "favorite"), ("My tools", "custom"),
        ):
            self.filter_combo.addItem(label, key)
        self.filter_combo.currentIndexChanged.connect(self._apply_filter)
        layout.addWidget(self.filter_combo)

        self.tools_table = make_table(["", "Tool", "Status"], stretch=1)
        self.tools_table.itemSelectionChanged.connect(self._on_tool_selected)
        layout.addWidget(self.tools_table, stretch=1)
        self.count_label = QLabel("")
        self.count_label.setObjectName("pageSubtitle")
        layout.addWidget(self.count_label)
        box.setMinimumWidth(230)
        return box

    def _build_workspace(self) -> QWidget:
        box = QWidget()
        layout = QVBoxLayout(box)
        layout.setContentsMargins(6, 0, 0, 0)
        layout.setSpacing(6)

        title_row = QHBoxLayout()
        self.title_label = QLabel("")
        self.title_label.setStyleSheet("font-size: 15px; font-weight: 600;")
        title_row.addWidget(self.title_label, stretch=1)
        self.favorite_btn = QPushButton(f"{_STAR} Favorite")
        self.favorite_btn.setCheckable(True)
        self.favorite_btn.clicked.connect(self._toggle_favorite)
        title_row.addWidget(self.favorite_btn)
        layout.addLayout(title_row)
        self.notes_label = QLabel("")
        self.notes_label.setObjectName("pageSubtitle")
        self.notes_label.setWordWrap(True)
        self.notes_label.setTextInteractionFlags(Qt.TextSelectableByMouse)
        layout.addWidget(self.notes_label)

        splitter = QSplitter(Qt.Orientation.Vertical)
        self.setup_tabs = QTabWidget()
        self.setup_tabs.addTab(self._build_run_tab(), "Run")
        self.setup_tabs.addTab(self._build_options_tab(), "Options")
        splitter.addWidget(self.setup_tabs)
        splitter.addWidget(self._build_output())
        splitter.setStretchFactor(0, 1)
        splitter.setStretchFactor(1, 1)
        splitter.setChildrenCollapsible(False)
        layout.addWidget(splitter, stretch=1)
        return box

    @staticmethod
    def _scrollable(content: QWidget) -> QScrollArea:
        area = QScrollArea()
        area.setWidgetResizable(True)
        area.setWidget(content)
        return area

    def _build_run_tab(self) -> QWidget:
        tab = QWidget()
        layout = QVBoxLayout(tab)
        layout.setContentsMargins(8, 8, 8, 8)
        layout.setSpacing(6)

        presets = QHBoxLayout()
        presets.addWidget(QLabel("Preset:"))
        self.preset_combo = QComboBox()
        self.preset_combo.activated.connect(self._load_preset)
        presets.addWidget(self.preset_combo, stretch=1)
        self.save_preset_btn = QPushButton("Save…")
        self.save_preset_btn.setToolTip("Save the values below under a name.")
        self.save_preset_btn.clicked.connect(self._save_preset_dialog)
        self.delete_preset_btn = QPushButton("Delete")
        self.delete_preset_btn.clicked.connect(self._delete_preset)
        presets.addWidget(self.save_preset_btn)
        presets.addWidget(self.delete_preset_btn)
        layout.addLayout(presets)

        form_box = QWidget()
        self.form = QFormLayout(form_box)
        self.form.setFieldGrowthPolicy(QFormLayout.ExpandingFieldsGrow)
        self.form.setContentsMargins(0, 0, 6, 0)
        layout.addWidget(self._scrollable(form_box), stretch=1)

        self.auth_cb = QCheckBox("I am authorized to run this tool on this target or file")
        layout.addWidget(self.auth_cb)

        preview = QHBoxLayout()
        self.cmd_preview = QLineEdit()
        self.cmd_preview.setReadOnly(True)
        self.cmd_preview.setFont(make_mono_font())
        self.cmd_preview.setToolTip("The exact command that will run.")
        self.copy_btn = QPushButton("Copy")
        self.copy_btn.clicked.connect(lambda: QApplication.clipboard().setText(self.cmd_preview.text()))
        preview.addWidget(self.cmd_preview, stretch=1)
        preview.addWidget(self.copy_btn)
        layout.addLayout(preview)

        buttons = QHBoxLayout()
        self.run_status = QLabel("Idle")
        self.run_status.setObjectName("pageSubtitle")
        self.run_status.setWordWrap(True)
        buttons.addWidget(self.run_status, stretch=1)
        self.cancel_btn = QPushButton("Cancel")
        self.cancel_btn.setEnabled(False)
        self.cancel_btn.clicked.connect(self._cancel_run)
        self.run_btn = QPushButton("Run")
        self.run_btn.setObjectName("primaryButton")
        self.run_btn.clicked.connect(self._start_run)
        buttons.addWidget(self.cancel_btn)
        buttons.addWidget(self.run_btn)
        layout.addLayout(buttons)
        return tab

    def _build_options_tab(self) -> QWidget:
        content = QWidget()
        form = QFormLayout(content)
        form.setFieldGrowthPolicy(QFormLayout.ExpandingFieldsGrow)
        self.timeout_spin = QSpinBox()
        self.timeout_spin.setRange(5, 86400)
        self.timeout_spin.setSuffix(" s")
        self.timeout_spin.setToolTip("Stop the tool if it runs longer than this.")
        form.addRow("Time limit:", self.timeout_spin)

        self.extra_edit = QLineEdit()
        self.extra_edit.setPlaceholderText("For example: --verbose")
        self.extra_edit.setToolTip("Added to every command for this tool. You confirm the command before it runs.")
        self.extra_edit.textChanged.connect(self._update_cmd_preview)
        form.addRow("Extra arguments:", self.extra_edit)

        self.path_edit = QLineEdit()
        self.path_edit.setPlaceholderText("Found automatically")
        self.path_browse_btn = QPushButton("Browse…")
        self.path_browse_btn.clicked.connect(lambda: self._browse_field(self.path_edit))
        path_row = QHBoxLayout()
        path_row.addWidget(self.path_edit, stretch=1)
        path_row.addWidget(self.path_browse_btn)
        form.addRow("Program file:", path_row)

        row = QHBoxLayout()
        self.edit_tool_btn = QPushButton("Edit tool…")
        self.edit_tool_btn.clicked.connect(self._edit_custom_tool)
        self.delete_tool_btn = QPushButton("Delete tool")
        self.delete_tool_btn.clicked.connect(self._delete_custom_tool)
        self.reset_options_btn = QPushButton("Reset")
        self.reset_options_btn.clicked.connect(self._reset_options)
        self.save_options_btn = QPushButton("Save options")
        self.save_options_btn.setObjectName("primaryButton")
        self.save_options_btn.clicked.connect(self.save_options)
        row.addWidget(self.edit_tool_btn)
        row.addWidget(self.delete_tool_btn)
        row.addStretch(1)
        row.addWidget(self.reset_options_btn)
        row.addWidget(self.save_options_btn)
        form.addRow(row)
        return self._scrollable(content)

    def _build_output(self) -> QWidget:
        box = QWidget()
        layout = QVBoxLayout(box)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(6)
        self.output_tabs = QTabWidget()

        findings = QSplitter(Qt.Orientation.Vertical)
        self.findings_table = make_table(["Severity", "Finding", "Confidence"], stretch=1)
        self.findings_table.itemSelectionChanged.connect(self._show_finding_detail)
        self.findings_out = QPlainTextEdit()
        self.findings_out.setReadOnly(True)
        self.findings_out.setFont(make_mono_font())
        self.findings_out.setPlaceholderText("Run a tool, then select a finding to see its details.")
        findings.addWidget(self.findings_table)
        findings.addWidget(self.findings_out)
        self.output_tabs.addTab(findings, "Findings")

        self.raw_out = QPlainTextEdit()
        self.raw_out.setReadOnly(True)
        self.raw_out.setFont(make_mono_font())
        self.raw_out.setLineWrapMode(QPlainTextEdit.NoWrap)
        self.raw_out.setPlaceholderText("The tool's own output appears here.")
        self.output_tabs.addTab(self.raw_out, "Raw output")

        self.history_table = make_table(["Time", "Tool", "Result", "Findings", "Seconds"], stretch=1)
        self.history_table.setToolTip("Double-click a run to show its results again.")
        self.history_table.cellDoubleClicked.connect(lambda row, _col: self._show_result(self._history[row]))
        self.output_tabs.addTab(self.history_table, "History")
        layout.addWidget(self.output_tabs, stretch=1)

        row = QHBoxLayout()
        row.addStretch(1)
        self.save_findings_btn = QPushButton("Save to investigation")
        self.save_findings_btn.setToolTip("Adds these findings to the Detections page, the timeline, and reports.")
        self.save_findings_btn.clicked.connect(self.save_findings)
        self.export_btn = QPushButton("Export…")
        self.export_btn.clicked.connect(self._export_dialog)
        row.addWidget(self.save_findings_btn)
        row.addWidget(self.export_btn)
        layout.addLayout(row)
        self.save_findings_btn.setEnabled(False)
        self.export_btn.setEnabled(False)
        return box

    # ------------------------------------------------------------------ #
    # Tool list
    # ------------------------------------------------------------------ #
    def refresh_tools(self) -> None:
        """Look for installed tools again, in the background."""
        if self._scan_job_id is not None:
            return
        self.refresh_btn.setEnabled(False)
        self.refresh_btn.setText("Scanning…")
        configure_custom_paths(self._settings.tool_options)
        self._scan_job_id = self._job_manager.submit(scan_tools, list(self._settings.custom_tools))

    def _options(self, adapter_id: str) -> dict:
        return self._settings.tool_options.get(adapter_id) or {}

    def _load_tools(self, select: Optional[str] = None) -> None:
        select = select or (self._adapter.adapter_id if self._adapter else None)
        adapters = sorted(
            self._registry.list_adapters(),
            key=lambda a: (
                not self._options(a.adapter_id).get("favorite"), not a.is_available(), a.display_name.lower()
            ),
        )
        self.tools_table.blockSignals(True)
        self.tools_table.setRowCount(len(adapters))
        for r, adapter in enumerate(adapters):
            star = QTableWidgetItem(_STAR if self._options(adapter.adapter_id).get("favorite") else "")
            star.setData(Qt.UserRole, adapter.adapter_id)
            name = QTableWidgetItem(adapter.display_name)
            name.setToolTip(f"{adapter.description}\n{', '.join(adapter.capabilities)}")
            status = QTableWidgetItem("Installed" if adapter.is_available() else "Not installed")
            for c, item in enumerate((star, name, status)):
                self.tools_table.setItem(r, c, item)
        self.tools_table.blockSignals(False)
        self._adapter = None  # the registry has new objects; show the form afresh
        self._apply_filter()
        if not (select and self.select_tool(select)) and adapters:
            self.select_tool(adapters[0].adapter_id)

    def _apply_filter(self) -> None:
        text = self.search.text().strip().lower()
        mode = self.filter_combo.currentData()
        shown = 0
        for r in range(self.tools_table.rowCount()):
            adapter = self._registry.get_adapter(self.tools_table.item(r, 0).data(Qt.UserRole))
            if adapter is None:
                continue
            words = f"{adapter.display_name} {adapter.executable_name} {adapter.description} {' '.join(adapter.capabilities)}"
            visible = text in words.lower() and {
                "all": True,
                "installed": adapter.is_available(),
                "missing": not adapter.is_available(),
                "favorite": bool(self._options(adapter.adapter_id).get("favorite")),
                "custom": isinstance(adapter, CustomAdapter),
            }[mode]
            self.tools_table.setRowHidden(r, not visible)
            shown += visible
        installed = len(self._registry.available_adapters())
        self.count_label.setText(f"{shown} shown · {installed} of {self.tools_table.rowCount()} installed")

    def select_tool(self, adapter_id: str) -> bool:
        """Show a tool's form; returns False if there is no such tool."""
        for r in range(self.tools_table.rowCount()):
            if self.tools_table.item(r, 0).data(Qt.UserRole) == adapter_id:
                self.tools_table.selectRow(r)
                self._on_tool_selected()
                return True
        return False

    def tool_ids(self) -> list[str]:
        return [a.adapter_id for a in self._registry.list_adapters()]

    def field_keys(self) -> list[str]:
        return list(self._field_widgets)

    @property
    def current_task(self) -> str:
        """Describe the background work in progress, if any."""
        if self._active_job_id:
            return f"running {self._running_tool}"
        return "looking for installed tools" if self._scan_job_id else ""

    def prepare_tool(self, adapter_id: str, values: object = None) -> bool:
        """Show a tool with some fields filled in.  It is not started."""
        if self._registry.get_adapter(adapter_id) is None:
            return False
        self.search.clear()
        self.filter_combo.setCurrentIndex(0)
        self.select_tool(adapter_id)
        self.setup_tabs.setCurrentIndex(0)
        self.auth_cb.setChecked(False)  # the user must confirm what was filled in
        if isinstance(values, dict):
            self._set_form_values(values)
        return True

    def _on_tool_selected(self) -> None:
        rows = {index.row() for index in self.tools_table.selectedIndexes()}
        if not rows:
            return
        adapter = self._registry.get_adapter(self.tools_table.item(rows.pop(), 0).data(Qt.UserRole))
        if adapter is None or adapter is self._adapter:
            return
        self._keep_draft()
        self._adapter = adapter
        self._show_adapter()

    def _toggle_favorite(self) -> None:
        if self._adapter:
            options = self._settings.tool_options.setdefault(self._adapter.adapter_id, {})
            options["favorite"] = self.favorite_btn.isChecked()
            self._save_settings()
            self._keep_draft()
            self._load_tools()

    # ------------------------------------------------------------------ #
    # Form
    # ------------------------------------------------------------------ #
    def _keep_draft(self) -> None:
        if self._adapter:
            self._drafts[self._adapter.adapter_id] = self._form_values()

    def _show_adapter(self) -> None:
        adapter = self._adapter
        info = adapter.info
        self.title_label.setText(adapter.display_name)
        version = f" · {info.version}" if info.version and info.version != "unknown" else ""
        self.notes_label.setText(f"{adapter.description}{version}" if info.available else f"{adapter.description}\n{info.error}")

        while self.form.rowCount():
            self.form.removeRow(0)
        self._field_widgets.clear()
        for field in adapter.fields:
            self._add_field_row(field)
        self._set_form_values(self._drafts.get(adapter.adapter_id, {}))
        self.auth_cb.setChecked(False)  # confirm again for each tool
        self.auth_cb.setVisible(adapter.requires_authorization)

        options = self._options(adapter.adapter_id)
        is_custom = isinstance(adapter, CustomAdapter)
        self.favorite_btn.setChecked(bool(options.get("favorite")))
        self.timeout_spin.setValue(int(options.get("timeout") or DEFAULT_TIMEOUT))
        self.extra_edit.setText(str(options.get("extra_args") or ""))
        self.path_edit.setText("" if is_custom else str(options.get("path") or ""))
        self.path_edit.setEnabled(not is_custom)  # set in the tool's own definition
        self.path_browse_btn.setEnabled(not is_custom)
        self.edit_tool_btn.setVisible(is_custom)
        self.delete_tool_btn.setVisible(is_custom)
        self._reload_presets()
        if self._active_job_id is None:
            self.run_status.setText("Ready" if info.available else "Not installed")
        self._update_buttons()
        self._update_cmd_preview()

    def _add_field_row(self, field: AdapterField) -> None:
        label = f"{field.label}{' *' if field.required else ''}:"
        row: object
        if field.kind == "integer":
            widget = QSpinBox()
            widget.setRange(
                field.minimum if field.minimum is not None else 0,
                field.maximum if field.maximum is not None else 100000,
            )
            widget.valueChanged.connect(self._update_cmd_preview)
            row = widget
        elif field.kind == "choice":
            widget = QComboBox()
            widget.addItems(list(field.choices))
            widget.currentTextChanged.connect(self._update_cmd_preview)
            row = widget
        else:
            widget = QLineEdit()
            widget.setPlaceholderText(field.placeholder)
            widget.textChanged.connect(self._update_cmd_preview)
            row = widget
            if field.kind in ("file", "directory"):
                browse = QPushButton("Browse…")
                browse.clicked.connect(lambda _=False, w=widget, k=field.kind: self._browse_field(w, k))
                row = QHBoxLayout()
                row.setContentsMargins(0, 0, 0, 0)
                row.addWidget(widget, stretch=1)
                row.addWidget(browse)
        if field.help_text:
            widget.setToolTip(field.help_text)
        self.form.addRow(label, row)
        self._field_widgets[field.key] = widget
        self._set_widget(widget, field.default)

    @staticmethod
    def _set_widget(widget: QWidget, value: object) -> None:
        if isinstance(widget, QSpinBox):
            try:
                widget.setValue(int(value))  # type: ignore[call-overload]
            except (TypeError, ValueError):
                pass
        elif isinstance(widget, QComboBox):
            if widget.findText(str(value)) >= 0:
                widget.setCurrentText(str(value))
        else:
            widget.setText(str(value or ""))

    def _form_values(self) -> dict:
        values: dict = {}
        for key, widget in self._field_widgets.items():
            if isinstance(widget, QSpinBox):
                values[key] = widget.value()
            elif isinstance(widget, QComboBox):
                values[key] = widget.currentText()
            else:
                values[key] = widget.text().strip()
        return values

    def _set_form_values(self, values: dict) -> None:
        for key, value in values.items():
            if key in self._field_widgets:
                self._set_widget(self._field_widgets[key], value)

    def _browse_field(self, line_edit: QLineEdit, kind: str = "file") -> None:
        if kind == "directory":
            path = QFileDialog.getExistingDirectory(self, "Select a folder", line_edit.text())
        else:
            path, _ = QFileDialog.getOpenFileName(self, "Select a file", line_edit.text())
        if path:
            line_edit.setText(path)

    def _build_config(self) -> dict:
        """Return the form as adapter input; raises ValueError for bad extra arguments."""
        return {
            **self._form_values(),
            "authorized": self.auth_cb.isChecked(),
            "extra_args": split_arguments(self.extra_edit.text()),
        }

    def _update_cmd_preview(self) -> None:
        if self._adapter is None:
            return
        try:
            self.cmd_preview.setText(display_command(self._adapter.build_command(self._build_config())))
            self.cmd_preview.setCursorPosition(0)
        except Exception:
            self.cmd_preview.setText("(fill in the required fields)")

    def _update_buttons(self) -> None:
        idle = self._active_job_id is None
        self.run_btn.setEnabled(idle and self._adapter is not None and self._adapter.is_available())
        self.cancel_btn.setEnabled(not idle)

    # ------------------------------------------------------------------ #
    # Presets and options
    # ------------------------------------------------------------------ #
    def _reload_presets(self, select: str = "") -> None:
        presets = self._settings.tool_presets.get(self._adapter.adapter_id) or {}
        self.preset_combo.clear()
        self.preset_combo.addItem("Choose a preset…" if presets else "No presets saved")
        self.preset_combo.addItems(sorted(presets))
        if select:
            self.preset_combo.setCurrentText(select)
        self.delete_preset_btn.setEnabled(bool(presets))

    def _load_preset(self, index: int) -> None:
        if index > 0:
            presets = self._settings.tool_presets.get(self._adapter.adapter_id) or {}
            self._set_form_values(presets.get(self.preset_combo.currentText()) or {})

    def _save_preset_dialog(self) -> None:
        if self._adapter is None:
            return
        name, ok = QInputDialog.getText(self, "Save preset", "Name:")
        if ok and name.strip():
            self.save_preset(name.strip())

    def save_preset(self, name: str) -> None:
        """Save the current form values under ``name``."""
        self._settings.tool_presets.setdefault(self._adapter.adapter_id, {})[name] = self._form_values()
        self._save_settings()
        self._reload_presets(select=name)

    def _delete_preset(self) -> None:
        if self.preset_combo.currentIndex() > 0:
            presets = self._settings.tool_presets.get(self._adapter.adapter_id) or {}
            presets.pop(self.preset_combo.currentText(), None)
            self._save_settings()
            self._reload_presets()

    def save_options(self) -> None:
        """Remember this tool's time limit, extra arguments, and program file."""
        if self._adapter is None:
            return
        try:
            split_arguments(self.extra_edit.text())
        except ValueError as exc:
            self.banner.set_notice(f"Extra arguments: {exc}.", kind="danger")
            return
        options = self._settings.tool_options.setdefault(self._adapter.adapter_id, {})
        path = self.path_edit.text().strip()
        path_changed = path != str(options.get("path") or "")
        options.update(timeout=self.timeout_spin.value(), extra_args=self.extra_edit.text().strip(), path=path)
        self._save_settings()
        self.banner.set_notice(f"Options saved for {self._adapter.display_name}.", kind="ok")
        if path_changed:
            self.refresh_tools()

    def _reset_options(self) -> None:
        self.timeout_spin.setValue(DEFAULT_TIMEOUT)
        self.extra_edit.clear()
        self.path_edit.clear()
        self.save_options()

    # ------------------------------------------------------------------ #
    # User-defined tools
    # ------------------------------------------------------------------ #
    def _add_custom_tool(self) -> None:
        dialog = CustomToolDialog(taken_names={t.get("name", "") for t in self._settings.custom_tools}, parent=self)
        if dialog.exec() == QDialog.Accepted:
            self.save_custom_tool(dialog.definition())

    def _edit_custom_tool(self) -> None:
        if not isinstance(self._adapter, CustomAdapter):
            return
        current = self._adapter.definition
        others = {t.get("name", "") for t in self._settings.custom_tools if t.get("name") != current["name"]}
        dialog = CustomToolDialog(current, others, self)
        if dialog.exec() == QDialog.Accepted:
            self.save_custom_tool(dialog.definition(), replaces=current["name"])

    def save_custom_tool(self, definition: dict, replaces: Optional[str] = None) -> None:
        """Add a tool, or replace the one named ``replaces``."""
        settings = self._settings
        settings.custom_tools = [t for t in settings.custom_tools if t.get("name") != replaces] + [definition]
        new_id = f"custom:{definition['name']}"
        if replaces and replaces != definition["name"]:  # keep its options and presets
            for store in (settings.tool_options, settings.tool_presets):
                if f"custom:{replaces}" in store:
                    store[new_id] = store.pop(f"custom:{replaces}")
        self._save_settings()
        self._registry.remove(f"custom:{replaces}")
        self._registry.register(CustomAdapter(definition))
        self._load_tools(select=new_id)
        self.tools_changed.emit()

    def _delete_custom_tool(self) -> None:
        if not isinstance(self._adapter, CustomAdapter):
            return
        name = self._adapter.display_name
        question = f"Delete the tool '{name}' with its options and presets? The program itself stays installed."
        if QMessageBox.question(self, "Delete tool", question) != QMessageBox.Yes:
            return
        settings, adapter_id = self._settings, self._adapter.adapter_id
        settings.custom_tools = [t for t in settings.custom_tools if t.get("name") != name]
        settings.tool_options.pop(adapter_id, None)
        settings.tool_presets.pop(adapter_id, None)
        self._save_settings()
        self._registry.remove(adapter_id)
        self._load_tools()
        self.tools_changed.emit()

    # ------------------------------------------------------------------ #
    # Running
    # ------------------------------------------------------------------ #
    def _start_run(self) -> None:
        adapter = self._adapter
        if adapter is None or not adapter.is_available() or self._active_job_id is not None:
            return
        try:
            config = self._build_config()
        except ValueError as exc:
            self.run_status.setText(f"Extra arguments: {exc}.")
            return
        errors = adapter.validate_config(config)
        if errors:
            self.run_status.setText(" ".join(errors))
            return
        if adapter.requires_authorization or config["extra_args"]:
            question = (
                f"Run this command?\n\n{display_command(adapter.build_command(config))}\n\n"
                "Only run it against systems and files you are authorized to test."
            )
            if QMessageBox.question(self, "Confirm run", question, QMessageBox.Yes | QMessageBox.No, QMessageBox.No) != QMessageBox.Yes:
                self.run_status.setText("Not started")
                return
        self.start_run(config)

    def start_run(self, config: dict) -> None:
        """Run the selected tool in the background with a checked ``config``."""
        adapter = self._adapter
        timeout = float(self.timeout_spin.value())
        self._running_config = config
        self._running_tool = adapter.display_name
        self.run_status.setText(f"Running {adapter.display_name}…")

        def _work(cancel=None):
            return adapter, adapter.run(config, timeout=timeout, cancel=cancel)

        self._active_job_id = self._job_manager.submit(_work)
        self._update_buttons()

    def _cancel_run(self) -> None:
        if self._active_job_id:
            self._job_manager.cancel(self._active_job_id)
            self.run_status.setText("Stopping…")

    def _on_job_completed(self, job_id: str, payload) -> None:
        if job_id == self._scan_job_id:
            self._finish_scan()
            self._registry = payload
            set_cached_registry(payload)
            self._keep_draft()
            self._load_tools()
            self.tools_changed.emit()
        elif job_id == self._active_job_id:
            self._active_job_id = None
            adapter, result = payload
            entry = (datetime.now().strftime("%H:%M:%S"), adapter, self._running_config, result)
            self._history.insert(0, entry)
            del self._history[MAX_HISTORY:]
            self._fill_history()
            self._show_result(entry)
            self._update_buttons()

    def _on_job_failed(self, job_id: str, error: str) -> None:
        if job_id == self._scan_job_id:
            self._finish_scan()
            self.banner.set_notice(f"Tool scan failed: {error}", kind="danger")
        elif job_id == self._active_job_id:
            self._active_job_id = None
            self.run_status.setText(f"{self._running_tool} failed: {error}")
            self._update_buttons()

    def _on_job_cancelled(self, job_id: str) -> None:
        if job_id == self._scan_job_id:
            self._finish_scan()
        elif job_id == self._active_job_id:
            self._active_job_id = None
            self.run_status.setText(f"{self._running_tool} was cancelled")
            self._update_buttons()

    def _finish_scan(self) -> None:
        self._scan_job_id = None
        self.refresh_btn.setEnabled(True)
        self.refresh_btn.setText("Re-scan tools")

    # ------------------------------------------------------------------ #
    # Results
    # ------------------------------------------------------------------ #
    def _fill_history(self) -> None:
        self.history_table.setRowCount(len(self._history))
        for r, (when, adapter, _config, result) in enumerate(self._history):
            seconds = f"{result.duration_seconds:.1f}" if result.duration_seconds is not None else ""
            for c, text in enumerate((when, adapter.display_name, result.status.value, str(len(result.findings)), seconds)):
                self.history_table.setItem(r, c, QTableWidgetItem(text))

    def _show_result(self, entry: tuple[str, BaseAdapter, dict, AdapterResult]) -> None:
        self._shown = entry
        _when, adapter, _config, result = entry
        parts = [f"{adapter.display_name}: {result.status.value}"]
        if result.exit_code not in (None, 0):
            parts.append(f"exit code {result.exit_code}")
        if result.error:
            parts.append(result.error)
        parts.append(f"{len(result.findings)} finding(s)")
        self.run_status.setText(" · ".join(parts))
        self.findings_table.setRowCount(len(result.findings))
        for r, finding in enumerate(result.findings):
            self.findings_table.setItem(r, 0, severity_item(finding.get("severity")))
            title = QTableWidgetItem(str(finding.get("title") or ""))
            title.setToolTip(str(finding.get("explanation") or ""))
            self.findings_table.setItem(r, 1, title)
            self.findings_table.setItem(r, 2, QTableWidgetItem(str(finding.get("confidence") or "")))
        self.raw_out.setPlainText(result.raw_output or result.error or "")
        self.save_findings_btn.setEnabled(bool(result.findings) and self._db_path is not None)
        self.export_btn.setEnabled(True)
        if result.findings:
            self.findings_table.selectRow(0)
            self._show_finding_detail()
        else:
            self.findings_out.setPlainText("" if result.status is AdapterStatus.FAILED else "No findings in this output.")
        self.output_tabs.setCurrentIndex(0 if result.findings else 1)

    def _show_finding_detail(self) -> None:
        rows = {index.row() for index in self.findings_table.selectedIndexes()}
        findings = self._shown[3].findings if self._shown else []
        if rows and max(rows) < len(findings):
            finding = findings[min(rows)]
            observed = json.dumps(finding.get("observed_data") or {}, indent=2, default=str)
            self.findings_out.setPlainText(f"{finding.get('title')}\n\n{finding.get('explanation') or ''}\n\n{observed}")

    def save_findings(self) -> int:
        """Store the findings shown so they appear in investigations and reports."""
        if self._shown is None or self._db_path is None:
            return 0
        _when, adapter, config, result = self._shown
        source = next((str(config[f.key]) for f in adapter.fields if f.kind == "file" and config.get(f.key)), None)
        now = datetime.now(timezone.utc).isoformat()
        with get_connection(self._db_path) as conn:
            conn.execute("BEGIN")
            try:
                for item in result.findings:
                    observed = item.get("observed_data")
                    observed = observed if isinstance(observed, dict) else {"value": observed}
                    identity = json.dumps([adapter.adapter_id, source, item.get("title"), observed], sort_keys=True, default=str)
                    save_finding(
                        conn,
                        Finding(
                            finding_id=f"tool-{hashlib.sha256(identity.encode()).hexdigest()[:20]}",
                            category=str(item.get("category") or "tool_result"),
                            severity=str(item.get("severity") or "info"),
                            confidence=str(item.get("confidence") or "low"),
                            title=str(item.get("title") or adapter.display_name),
                            explanation=str(item.get("explanation") or ""),
                            observed_data=observed,
                            source_file=source,
                            detection_rule=f"tool:{adapter.adapter_id}",
                            timestamp=now,
                        ),
                        now,
                    )
                conn.execute("COMMIT")
            except Exception:
                conn.execute("ROLLBACK")
                raise
        self.banner.set_notice(f"Saved {len(result.findings)} finding(s) to Investigations.", kind="ok")
        self.data_changed.emit()
        return len(result.findings)

    def _export_dialog(self) -> None:
        if self._shown is None:
            return
        name = f"{self._shown[1].executable_name}-result.json"
        path, _ = QFileDialog.getSaveFileName(
            self, "Export result", Path(name).name, "JSON with findings (*.json);;Raw output (*.txt)"
        )
        if not path:
            return
        try:
            self.export_result(Path(path))
            self.banner.set_notice(f"Exported to {path}.", kind="ok")
        except OSError as exc:
            self.banner.set_notice(f"Export failed: {exc}", kind="danger")

    def export_result(self, path: Path) -> None:
        """Write the result shown as JSON, or as raw text for a ``.txt`` path."""
        result = self._shown[3]
        if path.suffix.lower() == ".txt":
            text = result.raw_output
        else:
            text = json.dumps(
                {
                    "tool": result.adapter_name,
                    "command": result.command,
                    "status": result.status.value,
                    "exit_code": result.exit_code,
                    "findings": result.findings,
                    "raw_output": result.raw_output,
                },
                indent=2,
                default=str,
            )
        path.write_text(text, encoding="utf-8")
