"""AI Assistant & Plugin Ecosystem panel for SENTINEL.

Exposes optional AI provider configuration, explicit evidence reference
selection, consent + redaction controls, background (off-GUI-thread)
provider calls, and safe plugin manifest discovery/inspection.
"""

from __future__ import annotations

from pathlib import Path
from typing import Optional

from PySide6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QFormLayout,
    QGroupBox,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QMessageBox,
    QPlainTextEdit,
    QPushButton,
    QTableWidget,
    QTableWidgetItem,
    QTabWidget,
    QVBoxLayout,
    QWidget,
)

from sentinel.core.job_manager import JobManager
from sentinel.gui.theme import make_mono_font
from sentinel.gui.widgets import NoticeBanner, PageHeader
from sentinel.modules.ai.providers import AIResponse
from sentinel.modules.ai.registry import build_default_registry as build_ai_registry
from sentinel.modules.plugins import discover_plugins, user_plugins_dir


class AIAssistantPanel(QWidget):
    """Optional AI hypothesis assistant and plugin manifest registry viewer."""

    def __init__(self, job_manager: Optional[JobManager] = None, parent=None, *, plugins_dir: Optional[Path] = None):
        super().__init__(parent)
        self._job_manager = job_manager or JobManager(max_concurrent=2, parent=self)
        self._ai_registry = build_ai_registry()
        self._plugins_dir = plugins_dir or user_plugins_dir()
        self._discovery_errors: list[str] = []
        self._ai_job_id: Optional[str] = None
        self._job_manager.job_completed.connect(self._on_job_completed)
        self._job_manager.job_failed.connect(self._on_job_failed)
        self._setup_ui()
        self._refresh_providers()
        self._refresh_plugins()

    def _setup_ui(self) -> None:
        root = QVBoxLayout(self)
        root.setContentsMargins(20, 18, 20, 16)
        root.setSpacing(10)

        root.addWidget(
            PageHeader(
                "AI Assistant",
                "Optional explanation helper and plugin manifest registry. AI output is always labeled as a hypothesis.",
            )
        )

        self.tabs = QTabWidget()

        # --- AI tab -------------------------------------------------- #
        ai_tab = QWidget()
        ai_layout = QVBoxLayout(ai_tab)
        ai_layout.setContentsMargins(10, 10, 10, 10)
        ai_layout.setSpacing(8)

        ai_layout.addWidget(
            NoticeBanner(
                "AI is optional. Provide an endpoint/model and, for external providers, an API key environment variable. "
                "Explicit consent is required before sending data; responses are hypotheses, not verified evidence.",
                kind="warn",
            )
        )

        cfg_box = QGroupBox("Provider & privacy controls")
        form = QFormLayout(cfg_box)
        self.provider_combo = QComboBox()
        self.provider_combo.currentIndexChanged.connect(self._on_provider_changed)
        form.addRow("Provider:", self.provider_combo)

        self.base_url_edit = QLineEdit()
        self.base_url_edit.setPlaceholderText("https://api.openai.com/v1  or  http://localhost:11434")
        form.addRow("Endpoint:", self.base_url_edit)

        self.model_edit = QLineEdit()
        self.model_edit.setPlaceholderText("Model name (e.g. gpt-4o-mini, llama3.2)")
        form.addRow("Model:", self.model_edit)

        self.api_key_env_edit = QLineEdit()
        self.api_key_env_edit.setPlaceholderText("Env var name holding API key (never stored in settings)")
        form.addRow("API key env var:", self.api_key_env_edit)

        cfg_btn_row = QHBoxLayout()
        self.apply_cfg_btn = QPushButton("Apply configuration")
        self.apply_cfg_btn.clicked.connect(self._apply_config)
        self.check_btn = QPushButton("Check availability")
        self.check_btn.clicked.connect(self._check_availability)
        cfg_btn_row.addWidget(self.apply_cfg_btn)
        cfg_btn_row.addWidget(self.check_btn)
        cfg_btn_row.addStretch(1)
        form.addRow(cfg_btn_row)

        self.provider_status = QLabel("")
        self.provider_status.setObjectName("pageSubtitle")
        form.addRow("Availability:", self.provider_status)

        self.evidence_refs_edit = QLineEdit()
        self.evidence_refs_edit.setPlaceholderText("Comma-separated evidence/finding IDs to reference (explicit selection)")
        form.addRow("Evidence references:", self.evidence_refs_edit)

        self.redact_cb = QCheckBox("Redact sensitive fields before sending (recommended)")
        self.redact_cb.setChecked(True)
        form.addRow(self.redact_cb)

        self.consent_cb = QCheckBox("I consent to sending the selected prompt/references to this provider")
        form.addRow(self.consent_cb)
        ai_layout.addWidget(cfg_box)

        ai_layout.addWidget(QLabel("Prompt:"))
        self.prompt_edit = QPlainTextEdit()
        self.prompt_edit.setMaximumHeight(110)
        self.prompt_edit.setPlaceholderText("Ask for an explanation of a finding, config option, or investigation summary…")
        ai_layout.addWidget(self.prompt_edit)

        btn_row = QHBoxLayout()
        btn_row.addStretch(1)
        self.send_btn = QPushButton("Generate hypothesis")
        self.send_btn.setObjectName("primaryButton")
        self.send_btn.clicked.connect(self._send_prompt)
        btn_row.addWidget(self.send_btn)
        ai_layout.addLayout(btn_row)

        self.response_edit = QPlainTextEdit()
        self.response_edit.setReadOnly(True)
        self.response_edit.setFont(make_mono_font())
        self.response_edit.setPlaceholderText("AI responses (marked as hypotheses) will appear here.")
        ai_layout.addWidget(self.response_edit, stretch=1)

        self.tabs.addTab(ai_tab, "Assistant")

        # --- Plugins tab --------------------------------------------- #
        plugins_tab = QWidget()
        pl_layout = QVBoxLayout(plugins_tab)
        pl_layout.setContentsMargins(10, 10, 10, 10)
        pl_layout.setSpacing(8)
        pl_layout.addWidget(
            NoticeBanner(
                "Discovered plugins are metadata-only; SENTINEL never executes third-party plugin code. "
                "Plugins with system access, network, admin, or root permissions require explicit approval before enabling.",
                kind="info",
            )
        )
        self.plugin_errors_label = QLabel("")
        self.plugin_errors_label.setObjectName("pageSubtitle")
        self.plugin_errors_label.setWordWrap(True)
        pl_layout.addWidget(self.plugin_errors_label)

        self.plugins_table = QTableWidget(0, 6)
        self.plugins_table.setHorizontalHeaderLabels(
            ["Plugin ID", "Version", "Platforms", "Permissions", "Third-party", "Status"]
        )
        self.plugins_table.verticalHeader().setVisible(False)
        self.plugins_table.setEditTriggers(QTableWidget.NoEditTriggers)
        self.plugins_table.setSelectionBehavior(QTableWidget.SelectRows)
        self.plugins_table.setAlternatingRowColors(True)
        self.plugins_table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeToContents)
        self.plugins_table.horizontalHeader().setStretchLastSection(True)
        pl_layout.addWidget(self.plugins_table, stretch=1)
        self.plugins_empty = QLabel("No plugins are currently registered. Core analysis requires no plugins.")
        self.plugins_empty.setObjectName("pageSubtitle")
        pl_layout.addWidget(self.plugins_empty)

        pl_btn_row = QHBoxLayout()
        pl_btn_row.addStretch(1)
        self.plugin_rescan_btn = QPushButton("Rescan plugins")
        self.plugin_rescan_btn.clicked.connect(self._refresh_plugins)
        self.plugin_enable_btn = QPushButton("Enable selected")
        self.plugin_enable_btn.clicked.connect(self._enable_selected_plugin)
        pl_btn_row.addWidget(self.plugin_rescan_btn)
        pl_btn_row.addWidget(self.plugin_enable_btn)
        pl_layout.addLayout(pl_btn_row)
        self.tabs.addTab(plugins_tab, "Plugins")

        root.addWidget(self.tabs, stretch=1)

    # ------------------------------------------------------------------ #
    # Provider configuration
    # ------------------------------------------------------------------ #
    def _refresh_providers(self) -> None:
        self.provider_combo.blockSignals(True)
        self.provider_combo.clear()
        for provider in self._ai_registry.list_providers():
            self.provider_combo.addItem(provider.name, provider.provider_id)
        self.provider_combo.blockSignals(False)
        self._on_provider_changed()

    def _current_provider(self):
        pid = self.provider_combo.currentData()
        return self._ai_registry.get_provider(pid) if pid else None

    def _on_provider_changed(self) -> None:
        provider = self._current_provider()
        if provider is None:
            self.provider_status.setText("No provider selected")
            return
        cfg = provider.config
        self.base_url_edit.setText(cfg.base_url or "" if cfg else "")
        self.model_edit.setText(cfg.model or "" if cfg else "")
        self.api_key_env_edit.setText(cfg.api_key_env or "" if cfg else "")
        self.api_key_env_edit.setEnabled(bool(cfg and cfg.api_key_env))
        locality = "Local-only" if provider.is_local_only() else "External endpoint"
        self.provider_status.setText(f"Not checked · {locality}")

    def _apply_config(self) -> None:
        provider = self._current_provider()
        if provider is None:
            return
        self._ai_registry.configure_provider(
            provider.provider_id,
            base_url=self.base_url_edit.text(),
            model=self.model_edit.text(),
            api_key_env=self.api_key_env_edit.text() if self.api_key_env_edit.isEnabled() else None,
        )
        self._on_provider_changed()
        self.provider_status.setText("Configuration applied (in-memory only)")

    def _check_availability(self) -> None:
        provider = self._current_provider()
        if provider is None:
            return
        self.provider_status.setText("Checking…")
        self._job_manager.submit(self._availability_task, provider)

    @staticmethod
    def _availability_task(provider):
        return provider.provider_id, provider.is_available(), provider.is_local_only()

    def _send_prompt(self) -> None:
        provider = self._current_provider()
        if provider is None:
            return
        refs = [r.strip() for r in self.evidence_refs_edit.text().split(",") if r.strip()]
        prompt = self.prompt_edit.toPlainText().strip()
        if not prompt:
            self.response_edit.setPlainText("Enter a prompt first.")
            return
        if not self.consent_cb.isChecked() and provider.requires_consent():
            self.response_edit.setPlainText(
                "Consent required: check the consent box above before sending prompt or evidence references."
            )
            return

        redact = self.redact_cb.isChecked()
        self.send_btn.setEnabled(False)
        self.response_edit.setPlainText("Generating hypothesis in background…")
        self._ai_job_id = self._job_manager.submit(
            provider.generate,
            prompt,
            evidence_references=refs,
            consent=self.consent_cb.isChecked(),
            redact=redact,
        )

    # ------------------------------------------------------------------ #
    # Plugin discovery
    # ------------------------------------------------------------------ #
    def _refresh_plugins(self) -> None:
        discovery = discover_plugins(self._plugins_dir)
        self._plugin_registry = discovery.registry
        self._discovery_errors = discovery.errors
        self.plugin_errors_label.setText(
            "Manifest warnings: " + "; ".join(discovery.errors[:4]) if discovery.errors else ""
        )
        plugins = self._plugin_registry.list_plugins()
        self.plugins_table.setRowCount(len(plugins))
        self.plugins_empty.setVisible(len(plugins) == 0)
        self.plugin_enable_btn.setEnabled(bool(plugins))
        for i, info in enumerate(plugins):
            m = info.manifest
            vals = [
                m.plugin_id,
                m.version,
                ", ".join(m.supported_platforms),
                ", ".join(m.required_permissions) or "none",
                "Yes" if m.is_third_party else "No",
                "Enabled" if info.enabled else "Disabled",
            ]
            for c, v in enumerate(vals):
                self.plugins_table.setItem(i, c, QTableWidgetItem(v))

    def _enable_selected_plugin(self) -> None:
        row = self.plugins_table.currentRow()
        if row < 0 or row >= self.plugins_table.rowCount():
            return
        plugin_id = self.plugins_table.item(row, 0).text()
        info = self._plugin_registry.get_plugin(plugin_id)
        if info is None:
            return
        approved = True
        if self._plugin_registry.requires_user_approval(info.manifest):
            reply = QMessageBox.question(
                self,
                "Approve plugin permissions",
                f"Plugin '{plugin_id}' requests: {', '.join(info.manifest.required_permissions)}.\n\n"
                "Approve enabling this metadata entry? SENTINEL still will not execute third-party code.",
                QMessageBox.Yes | QMessageBox.No,
                QMessageBox.No,
            )
            approved = reply == QMessageBox.Yes
        self._plugin_registry.enable_plugin(plugin_id, user_approved=approved)
        self._refresh_plugins()

    # ------------------------------------------------------------------ #
    # Background job callbacks
    # ------------------------------------------------------------------ #
    def _on_job_completed(self, job_id: str, result) -> None:
        if job_id == self._ai_job_id:
            self._ai_job_id = None
            self.send_btn.setEnabled(True)
            self._render_ai_response(result)
        elif isinstance(result, tuple) and len(result) == 3 and result[0] == self.provider_combo.currentData():
            pid, available, local_only = result
            state = "Available" if available else "Not configured / unreachable"
            locality = "Local-only" if local_only else "External endpoint"
            self.provider_status.setText(f"{state} · {locality}")

    def _render_ai_response(self, resp: AIResponse) -> None:
        if resp.error:
            self.response_edit.setPlainText(f"AI request not completed: {resp.error}")
            return
        if not resp.consent_obtained:
            self.response_edit.setPlainText(
                "Consent required or provider unavailable: no data was sent."
            )
            return
        redaction = ", ".join(resp.redaction_summary) if resp.redaction_summary else "none"
        header = (
            f"Provider: {resp.provider} | Model: {resp.model or '-'} | Hypothesis: {resp.is_hypothesis} | "
            f"Redacted: {resp.redacted} ({redaction}) | Evidence refs: {resp.evidence_references}\n\n"
        )
        self.response_edit.setPlainText(header + resp.text)

    def _on_job_failed(self, job_id: str, error: str) -> None:
        if job_id == self._ai_job_id:
            self._ai_job_id = None
            self.send_btn.setEnabled(True)
            self.response_edit.setPlainText(f"AI request failed: {error}")
