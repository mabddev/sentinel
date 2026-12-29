"""AI Assistant & Plugin Ecosystem panel for SENTINEL.

A chat that can look through SENTINEL's findings, files, and pages to answer,
with consent and redaction controls, provider setup, and plugin manifests.
"""

from __future__ import annotations

from pathlib import Path
from typing import Optional, Union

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

from sentinel.core.config import ConfigService
from sentinel.core.job_manager import JobManager
from sentinel.core.session_keys import get_key, set_key
from sentinel.core.logging import get_logger
from sentinel.gui.ai_workspace import AIWorkspace, PendingJob
from sentinel.gui.widgets import NoticeBanner, PageHeader
from sentinel.modules.ai.agent import CLOUD_PROMPT_CHARS, LOCAL_PROMPT_CHARS, READ_ACTIONS, AgentRun, parse_action
from sentinel.modules.ai.openai_provider import HYPOTHESIS_PREFIX
from sentinel.modules.ai.providers import AIResponse
from sentinel.modules.ai.redaction import Redactor
from sentinel.modules.ai.registry import build_default_registry as build_ai_registry
from sentinel.modules.plugins import discover_plugins, user_plugins_dir

log = get_logger(__name__)

_TEMPLATES = (
    ("What needs attention?", "Look at my findings and evidence. What needs attention first, and why?"),
    ("Tell the story", "Work out what happened in the imported logs and captures, in time order. Cite the evidence."),
    ("Explain a log line", "Explain what this log line means and whether it needs attention:\n\n"),
    ("Plan an investigation", "I am investigating the activity below. List the next checks to make, in order, and why:\n\n"),
    ("Write an incident summary", "Write a short incident summary for a non-technical manager, using only these facts:\n\n"),
    ("Suggest hardening", "Suggest practical steps that would have prevented the activity below:\n\n"),
)


def _describe(args: dict) -> str:
    text = ", ".join(str(v) for v in args.values() if v not in (None, "", {}))
    return text if len(text) <= 100 else text[:100] + "…"


class AIAssistantPanel(QWidget):
    """Optional AI hypothesis assistant and plugin manifest registry viewer."""

    def __init__(
        self,
        job_manager: Optional[JobManager] = None,
        parent=None,
        *,
        plugins_dir: Optional[Path] = None,
        config: Optional[ConfigService] = None,
        workspace: Optional[AIWorkspace] = None,
    ):
        super().__init__(parent)
        self._job_manager = job_manager or JobManager(max_concurrent=2, parent=self)
        self._config = config
        self._workspace = workspace
        self._run: Optional[AgentRun] = None
        self._run_provider = None
        self._redactor = Redactor()  # numbered names stay the same for a whole chat
        self._run_redact: Union[bool, Redactor] = True
        self._pending_step: Optional[tuple[str, dict]] = None
        self._pending_job: Optional[PendingJob] = None
        self._step_job_id: Optional[str] = None
        self._history: list[tuple[str, str]] = []
        self._last_prompt = ""
        self._ai_registry = build_ai_registry()
        if config:
            for provider_id, options in config.settings.ai_options.items():
                known = {k: str(v) for k, v in options.items() if k in ("base_url", "model", "api_key_env")}
                self._ai_registry.configure_provider(provider_id, **known)
        self._plugins_dir = plugins_dir or user_plugins_dir()
        self._discovery_errors: list[str] = []
        self._ai_job_id: Optional[str] = None
        self._models_job_id: Optional[str] = None
        self._job_manager.job_completed.connect(self._on_job_completed)
        self._job_manager.job_failed.connect(self._on_job_failed)
        self._job_manager.job_cancelled.connect(self._on_job_cancelled)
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
                "Ask a cloud or local model to explain findings. Answers are suggestions to check, not evidence.",
            )
        )

        self.tabs = QTabWidget()

        self.tabs.addTab(self._build_chat_tab(), "Assistant")
        self.tabs.addTab(self._build_provider_tab(), "Provider")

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

    def _build_chat_tab(self) -> QWidget:
        tab = QWidget()
        layout = QVBoxLayout(tab)
        layout.setContentsMargins(10, 10, 10, 10)
        layout.setSpacing(8)

        top = QHBoxLayout()
        self.using_label = QLabel("")
        self.using_label.setObjectName("pageSubtitle")
        self.using_label.setWordWrap(True)
        top.addWidget(self.using_label, stretch=1)
        self.new_chat_btn = QPushButton("New chat")
        self.new_chat_btn.clicked.connect(self._new_chat)
        top.addWidget(self.new_chat_btn)
        layout.addLayout(top)

        self.response_edit = QPlainTextEdit()
        self.response_edit.setReadOnly(True)
        self.response_edit.setPlaceholderText(
            "Ask about your logs, captures, findings, or tool results. Answers are suggestions to check."
        )
        layout.addWidget(self.response_edit, stretch=1)

        self.workspace_cb = QCheckBox("Let the assistant read what is in SENTINEL and open pages")
        self.workspace_cb.setToolTip(
            "It can read findings, imported logs, captures, and tool results. "
            "It asks before opening a new file, and it cannot run tools or send lookups by itself."
        )
        self.workspace_cb.setChecked(self._workspace is not None)
        self.workspace_cb.setVisible(self._workspace is not None)
        layout.addWidget(self.workspace_cb)
        self.redact_cb = QCheckBox("Hide IP addresses, names, and secrets before sending")
        self.redact_cb.setToolTip("The model sees names such as IP-1 instead. You see the real values in its answers.")
        self.redact_cb.setChecked(True)
        layout.addWidget(self.redact_cb)
        self.consent_cb = QCheckBox("I consent to sending my questions, and the data the assistant reads, to this provider")
        self.consent_cb.toggled.connect(lambda checked: None if checked else self._stop())
        layout.addWidget(self.consent_cb)

        self.prompt_edit = QPlainTextEdit()
        self.prompt_edit.setMaximumHeight(90)
        self.prompt_edit.setPlaceholderText("For example: What happened in these logs, and what should I check first?")
        layout.addWidget(self.prompt_edit)

        row = QHBoxLayout()
        self.template_combo = QComboBox()
        self.template_combo.addItem("Insert a starter prompt…")
        for label, text in _TEMPLATES:
            self.template_combo.addItem(label, text)
        self.template_combo.activated.connect(self._insert_template)
        row.addWidget(self.template_combo)
        self.evidence_refs_edit = QLineEdit()
        self.evidence_refs_edit.setPlaceholderText("Finding IDs to mention (optional)")
        row.addWidget(self.evidence_refs_edit, stretch=1)
        self.stop_btn = QPushButton("Stop")
        self.stop_btn.setEnabled(False)
        self.stop_btn.clicked.connect(self._stop)
        row.addWidget(self.stop_btn)
        self.send_btn = QPushButton("Ask AI")
        self.send_btn.setObjectName("primaryButton")
        self.send_btn.clicked.connect(self._send_prompt)
        row.addWidget(self.send_btn)
        layout.addLayout(row)
        return tab

    def _build_provider_tab(self) -> QWidget:
        tab = QWidget()
        layout = QVBoxLayout(tab)
        layout.setContentsMargins(10, 10, 10, 10)
        layout.setSpacing(8)
        layout.addWidget(
            NoticeBanner(
                "Cloud providers receive what you send. Use Ollama or LM Studio to keep everything on this computer.",
                kind="warn",
            )
        )
        cfg_box = QGroupBox("Provider")
        form = QFormLayout(cfg_box)
        form.setFieldGrowthPolicy(QFormLayout.AllNonFixedFieldsGrow)
        self.provider_combo = QComboBox()
        self.provider_combo.currentIndexChanged.connect(self._on_provider_changed)
        form.addRow("Provider:", self.provider_combo)

        self.base_url_edit = QLineEdit()
        self.base_url_edit.setPlaceholderText("https://api.openai.com/v1  or  http://localhost:11434")
        form.addRow("Endpoint:", self.base_url_edit)

        self.model_combo = QComboBox()
        self.model_combo.setEditable(True)
        self.model_combo.setInsertPolicy(QComboBox.NoInsert)
        self.load_models_btn = QPushButton("Load models")
        self.load_models_btn.setToolTip("Asks the provider which models your key can use. Sends no evidence.")
        self.load_models_btn.clicked.connect(self._load_models)
        model_row = QHBoxLayout()
        model_row.addWidget(self.model_combo, stretch=1)
        model_row.addWidget(self.load_models_btn)
        form.addRow("Model:", model_row)

        self.key_edit = QLineEdit()
        self.key_edit.setEchoMode(QLineEdit.Password)
        self.api_key_env_edit = QLineEdit()
        self.api_key_env_edit.setToolTip("Environment variable to read the key from when none is pasted.")
        key_row = QHBoxLayout()
        key_row.addWidget(self.key_edit, stretch=2)
        key_row.addWidget(QLabel("or variable:"))
        key_row.addWidget(self.api_key_env_edit, stretch=1)
        form.addRow("API key:", key_row)

        cfg_btn_row = QHBoxLayout()
        self.apply_cfg_btn = QPushButton("Save provider")
        self.apply_cfg_btn.setToolTip("Remembers the endpoint, model, and variable name. The key itself is never saved.")
        self.apply_cfg_btn.clicked.connect(self._apply_config)
        self.check_btn = QPushButton("Check availability")
        self.check_btn.clicked.connect(self._check_availability)
        cfg_btn_row.addWidget(self.apply_cfg_btn)
        cfg_btn_row.addWidget(self.check_btn)
        cfg_btn_row.addStretch(1)
        form.addRow(cfg_btn_row)

        self.provider_status = QLabel("")
        self.provider_status.setObjectName("pageSubtitle")
        self.provider_status.setWordWrap(True)
        form.addRow("Status:", self.provider_status)
        layout.addWidget(cfg_box)
        layout.addStretch(1)
        return tab

    # ------------------------------------------------------------------ #
    # Provider configuration
    # ------------------------------------------------------------------ #
    def _refresh_providers(self) -> None:
        self.provider_combo.blockSignals(True)
        self.provider_combo.clear()
        for provider in self._ai_registry.list_providers():
            self.provider_combo.addItem(provider.name, provider.provider_id)
        if self._config:
            self.provider_combo.setCurrentIndex(max(0, self.provider_combo.findData(self._config.settings.ai_provider)))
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
        self.model_combo.clear()
        self.model_combo.setEditText(cfg.model or "" if cfg else "")
        self.api_key_env_edit.setText(cfg.api_key_env or "" if cfg else "")
        needs_key = bool(cfg and cfg.api_key_env)
        self.api_key_env_edit.setEnabled(needs_key)
        self.key_edit.setEnabled(needs_key)
        self.key_edit.clear()
        self.consent_cb.setChecked(False)  # consent is given to one provider at a time
        self._show_provider_state()

    def _show_provider_state(self, note: str = "") -> None:
        provider = self._current_provider()
        env = provider.config.api_key_env if provider.config else None
        has_key = bool(get_key(env))
        self.key_edit.setPlaceholderText(
            "Not needed" if not env
            else "A key is set. Paste another to replace it." if has_key
            else "Paste a key (forgotten when the app closes)"
        )
        place = "Runs on this computer" if provider.is_local_only() else "Cloud service"
        key_state = "" if not env else " · key set" if has_key else " · no key yet"
        state = f"{place}{key_state}{f' · {note}' if note else ''}"
        self.provider_status.setText(state)
        self.using_label.setText(f"{provider.name} · {provider.config.model or 'no model chosen'} · {state}")

    def _use_form(self) -> None:
        """Apply the form to the selected provider, and take over a pasted key."""
        provider = self._current_provider()
        self._ai_registry.configure_provider(
            provider.provider_id,
            base_url=self.base_url_edit.text(),
            model=self.model_combo.currentText(),
            api_key_env=self.api_key_env_edit.text() if self.api_key_env_edit.isEnabled() else None,
        )
        if self.key_edit.text().strip():
            set_key(provider.config.api_key_env, self.key_edit.text())
            self.key_edit.clear()

    def _apply_config(self) -> None:
        provider = self._current_provider()
        if provider is None:
            return
        self._use_form()
        note = "provider saved"
        if self._config:
            cfg = provider.config
            options = {"base_url": cfg.base_url or "", "model": cfg.model or ""}
            if cfg.api_key_env:
                options["api_key_env"] = cfg.api_key_env
            self._config.settings.ai_options[provider.provider_id] = options
            self._config.settings.ai_provider = provider.provider_id
            try:
                self._config.save()
            except OSError as exc:
                note = f"could not save: {exc}"
        self._show_provider_state(note)

    def _load_models(self) -> None:
        provider = self._current_provider()
        if provider is None or self._models_job_id is not None:
            return
        self._use_form()
        self.load_models_btn.setEnabled(False)
        self._show_provider_state("loading models…")
        self._models_job_id = self._job_manager.submit(
            lambda: (provider.provider_id, provider.fetch_models())
        )

    def _insert_template(self, index: int) -> None:
        if index > 0:
            self.prompt_edit.setPlainText(self.template_combo.currentData())
            self.template_combo.setCurrentIndex(0)

    def prepare_prompt(self, prompt: str, reference: str = "") -> None:
        """Fill in a prompt from another page.  Nothing is sent yet."""
        self.prompt_edit.setPlainText(prompt)
        self.evidence_refs_edit.setText(reference)
        self.consent_cb.setChecked(False)
        self.response_edit.appendPlainText("Review the prompt, tick the consent box, then choose Ask AI.\n")
        self.tabs.setCurrentIndex(0)

    def _check_availability(self) -> None:
        provider = self._current_provider()
        if provider is None:
            return
        self._use_form()
        self._show_provider_state("checking…")
        self._job_manager.submit(self._availability_task, provider)

    @staticmethod
    def _availability_task(provider):
        return provider.provider_id, provider.is_available(), provider.is_local_only()

    def _send_prompt(self) -> None:
        provider = self._current_provider()
        if provider is None:
            return
        prompt = self.prompt_edit.toPlainText().strip()
        if not prompt or self._ai_job_id or self._run:
            if not prompt:
                self.response_edit.appendPlainText("Enter a prompt first.\n")
            return
        if not self.consent_cb.isChecked() and provider.requires_consent():
            self.response_edit.appendPlainText("Consent required: tick the consent box first. Nothing was sent.\n")
            return
        self._use_form()
        self._show_provider_state()
        refs = [r.strip() for r in self.evidence_refs_edit.text().split(",") if r.strip()]
        self._run_provider = provider
        self._run_redact = self._redactor if self.redact_cb.isChecked() else False
        self._set_busy(True)
        self.response_edit.appendPlainText(f"You: {prompt}\n")
        self.prompt_edit.clear()
        self._last_prompt = prompt
        if self._workspace is not None and self.workspace_cb.isChecked():
            question = f"{prompt}\n(About: {', '.join(refs)})" if refs else prompt
            self._run = AgentRun(question, history=self._history[-6:])
            self._ask_next_step()
        else:
            self._ai_job_id = self._job_manager.submit(
                provider.generate, prompt, evidence_references=refs, consent=True, redact=self._run_redact
            )

    def _set_busy(self, busy: bool) -> None:
        self.send_btn.setEnabled(not busy)
        self.stop_btn.setEnabled(busy)

    def _finish(self, note: str = "") -> None:
        """End the current question; late results of its jobs are ignored."""
        self._run = self._ai_job_id = self._step_job_id = None
        self._pending_step = self._pending_job = None
        self._set_busy(False)
        if note:
            self.response_edit.appendPlainText(f"{note}\n")

    def _stop(self) -> None:
        if self._run or self._ai_job_id:
            if self._ai_job_id:
                self._job_manager.cancel(self._ai_job_id)
            self._finish("Stopped.")

    def _new_chat(self) -> None:
        self._stop()
        self._history.clear()
        self._redactor = Redactor()
        self.response_edit.clear()

    # ------------------------------------------------------------------ #
    # Working through a question step by step
    # ------------------------------------------------------------------ #
    def _ask_next_step(self) -> None:
        provider = self._run_provider
        limit = LOCAL_PROMPT_CHARS if provider.is_local_only() else CLOUD_PROMPT_CHARS
        try:
            prompt = self._run.prompt(self._workspace.overview(), limit)
        except Exception as exc:
            log.exception("Could not describe the workspace")
            self._finish(f"Could not read SENTINEL's data: {exc}")
            return
        self._ai_job_id = self._job_manager.submit(
            provider.generate, prompt, consent=True, redact=self._run_redact
        )

    def _handle_reply(self, response: AIResponse) -> None:
        action = None if response.error else parse_action(response.text)
        if action is None or self._run.out_of_steps:
            if action is not None:  # it ignored the instruction to answer
                self._finish("The assistant used all its steps without reaching an answer. Try a narrower question.")
                return
            self._render_ai_response(response)
            return
        name, args = action = (action[0], self._redactor.restore(action[1]))
        self.response_edit.appendPlainText(f"  · {name.replace('_', ' ')} {_describe(args)}".rstrip())
        self._pending_step = action
        if self._run.already_done(name, args):
            self._step_done("You already did this; the result is above.")
        elif name in READ_ACTIONS:
            self._step_job_id = self._job_manager.submit(self._workspace.read, name, args)
        else:
            run = self._run
            result = self._workspace.act(name, args)
            if self._run is not run:  # stopped while a question was on screen
                return
            if isinstance(result, PendingJob):
                self._pending_job = result
                self._step_job_id = result.job_id
            else:
                self._step_done(result)

    def _step_done(self, result: str) -> None:
        name, args = self._pending_step
        self._pending_step = self._pending_job = self._step_job_id = None
        self._run.add_step(name, args, result)
        self._ask_next_step()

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
            if self._run:
                self._handle_reply(result)
            else:
                self._render_ai_response(result)
        elif job_id == self._step_job_id:
            # The panel that ran a pending job handled this signal first.
            self._step_done(self._pending_job.outcome() if self._pending_job else result)
        elif job_id == self._models_job_id:
            self._models_job_id = None
            self.load_models_btn.setEnabled(True)
            provider_id, models = result
            if provider_id == self.provider_combo.currentData():
                chosen = self.model_combo.currentText()
                self.model_combo.clear()
                self.model_combo.addItems(models)
                self.model_combo.setEditText(chosen or (models[0] if models else ""))
                missing = f", but '{chosen}' is not one of them" if chosen and models and chosen not in models else ""
                self._show_provider_state(f"{len(models)} models available{missing}")
        elif isinstance(result, tuple) and len(result) == 3 and result[0] == self.provider_combo.currentData():
            self._show_provider_state("ready" if result[1] else "not configured or not reachable")

    def _render_ai_response(self, resp: AIResponse) -> None:
        if resp.error:
            self._finish(f"The request was not completed: {resp.error}")
            return
        if not resp.consent_obtained:
            self._finish("Consent required or provider unavailable: no data was sent.")
            return
        answer = self._redactor.restore(resp.text.removeprefix(HYPOTHESIS_PREFIX).strip())
        self._history.append((self._last_prompt, answer))
        hidden = f" · hidden: {', '.join(resp.redaction_summary)}" if resp.redaction_summary else ""
        self._finish(f"\nAI ({resp.model or resp.provider}, not verified{hidden}):\n{answer}")

    def _on_job_failed(self, job_id: str, error: str) -> None:
        if job_id == self._ai_job_id:
            self._finish(f"AI request failed: {error}")
        elif job_id == self._step_job_id:
            self._step_done(f"Error: {error}")
        elif job_id == self._models_job_id:
            self._models_job_id = None
            self.load_models_btn.setEnabled(True)
            self._show_provider_state(error)

    def _on_job_cancelled(self, job_id: str) -> None:
        if job_id == self._ai_job_id:
            self._finish("Cancelled.")
        elif job_id == self._step_job_id:
            self._step_done("The user cancelled this.")
