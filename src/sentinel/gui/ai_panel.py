"""AI Assistant & Plugin Ecosystem panel for SENTINEL.

Exposes optional AI provider selection, explicit evidence reference selection,
consent + redaction controls, and registered plugin manifest inspection.
"""

from __future__ import annotations

from PySide6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QFormLayout,
    QGroupBox,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QPlainTextEdit,
    QPushButton,
    QTableWidget,
    QTableWidgetItem,
    QTabWidget,
    QVBoxLayout,
    QWidget,
)

from sentinel.gui.theme import make_mono_font
from sentinel.gui.widgets import NoticeBanner, PageHeader
from sentinel.modules.ai.registry import build_default_registry as build_ai_registry
from sentinel.modules.plugins import build_default_registry as build_plugin_registry


class AIAssistantPanel(QWidget):
    """Optional AI hypothesis assistant and plugin registry viewer."""

    def __init__(self, parent=None):
        super().__init__(parent)
        self._ai_registry = build_ai_registry()
        self._plugin_registry = build_plugin_registry()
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
                "Backend note: live API completion calls are currently stubbed placeholders. "
                "Consent and redaction workflows are enforced; AI responses are never verified evidence.",
                kind="warn",
            )
        )

        cfg_box = QGroupBox("Provider & privacy controls")
        form = QFormLayout(cfg_box)
        self.provider_combo = QComboBox()
        self.provider_combo.currentIndexChanged.connect(self._on_provider_changed)
        form.addRow("Provider:", self.provider_combo)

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
                "Plugins with system access, network, admin, or root permissions require explicit user approval before enabling.",
                kind="info",
            )
        )
        self.plugins_table = QTableWidget(0, 6)
        self.plugins_table.setHorizontalHeaderLabels(
            ["Plugin ID", "Version", "Platforms", "Permissions", "Third-party", "Status"]
        )
        self.plugins_table.verticalHeader().setVisible(False)
        self.plugins_table.setEditTriggers(QTableWidget.NoEditTriggers)
        self.plugins_table.setAlternatingRowColors(True)
        self.plugins_table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeToContents)
        self.plugins_table.horizontalHeader().setStretchLastSection(True)
        pl_layout.addWidget(self.plugins_table, stretch=1)
        self.plugins_empty = QLabel("No plugins are currently registered. Core analysis requires no plugins.")
        self.plugins_empty.setObjectName("pageSubtitle")
        pl_layout.addWidget(self.plugins_empty)
        self.tabs.addTab(plugins_tab, "Plugins")

        root.addWidget(self.tabs, stretch=1)

    def _refresh_providers(self) -> None:
        self.provider_combo.clear()
        for provider in self._ai_registry.list_providers():
            self.provider_combo.addItem(provider.name, provider.provider_id)
        self._on_provider_changed()

    def _on_provider_changed(self) -> None:
        pid = self.provider_combo.currentData()
        provider = self._ai_registry.get_provider(pid) if pid else None
        if provider is None:
            self.provider_status.setText("No provider selected")
            return
        avail = "Available" if provider.is_available() else "Not configured / unreachable"
        locality = "Local-only" if provider.is_local_only() else "External endpoint"
        self.provider_status.setText(f"{avail} · {locality}")

    def _send_prompt(self) -> None:
        pid = self.provider_combo.currentData()
        provider = self._ai_registry.get_provider(pid) if pid else None
        if provider is None:
            return
        refs = [r.strip() for r in self.evidence_refs_edit.text().split(",") if r.strip()]
        prompt = self.prompt_edit.toPlainText().strip()
        if not prompt:
            self.response_edit.setPlainText("Enter a prompt first.")
            return
        resp = provider.generate(
            prompt,
            evidence_references=refs,
            consent=self.consent_cb.isChecked(),
            redact=self.redact_cb.isChecked(),
        )
        if not resp.consent_obtained:
            self.response_edit.setPlainText(
                "Consent required: check the consent box above before sending prompt or evidence references."
            )
            return
        header = (
            f"Provider: {resp.provider} | Hypothesis: {resp.is_hypothesis} | "
            f"Redacted: {resp.redacted} | Evidence refs: {resp.evidence_references}\n\n"
        )
        self.response_edit.setPlainText(header + resp.text)

    def _refresh_plugins(self) -> None:
        plugins = self._plugin_registry.list_plugins()
        self.plugins_table.setRowCount(len(plugins))
        self.plugins_empty.setVisible(len(plugins) == 0)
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
