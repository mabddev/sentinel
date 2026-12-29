"""Hash Intelligence panel for SENTINEL.

Provides:
1. Offline probabilistic hash format identification (single or batch).
2. Authorized local hash-auditing workflow backed by :class:`HashAuditWorkflow`
   and the optional Hashcat adapter, with redaction enabled by default.
"""

from __future__ import annotations

import json
from typing import Optional

from PySide6.QtWidgets import (
    QCheckBox,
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
from sentinel.modules.hashes.audit import HashAuditWorkflow
from sentinel.modules.hashes.identification import identify_hashes


class HashPanel(QWidget):
    """Hash identification and authorized local auditing workspace."""

    def __init__(self, job_manager: Optional[JobManager] = None, parent=None):
        super().__init__(parent)
        self._job_manager = job_manager or JobManager(max_concurrent=2, parent=self)
        self._workflow = HashAuditWorkflow(self._job_manager)
        self._active_job_id: Optional[str] = None
        self._job_manager.job_completed.connect(self._on_audit_completed)
        self._job_manager.job_failed.connect(self._on_audit_failed)
        self._job_manager.job_cancelled.connect(self._on_audit_cancelled)
        self._setup_ui()

    def _setup_ui(self) -> None:
        root = QVBoxLayout(self)
        root.setContentsMargins(20, 18, 20, 16)
        root.setSpacing(10)

        root.addWidget(
            PageHeader(
                "Hash Intelligence",
                "Identify likely hash algorithms locally and run authorized Hashcat wordlist audits.",
            )
        )

        self.tabs = QTabWidget()

        # --- Identify tab -------------------------------------------- #
        id_tab = QWidget()
        id_layout = QVBoxLayout(id_tab)
        id_layout.setContentsMargins(10, 10, 10, 10)
        id_layout.setSpacing(8)

        id_layout.addWidget(
            NoticeBanner(
                "Hash identification is probabilistic: length and character set alone "
                "cannot uniquely identify an algorithm. Ambiguous matches show all candidates.",
                kind="info",
            )
        )

        id_layout.addWidget(QLabel("Enter one hash per line:"))
        self.hash_input = QPlainTextEdit()
        self.hash_input.setFont(make_mono_font())
        self.hash_input.setMaximumHeight(140)
        self.hash_input.setPlaceholderText("e.g. 5d41402abc4b2a76b9719d911017c592")
        id_layout.addWidget(self.hash_input)

        btn_row = QHBoxLayout()
        self.clear_btn = QPushButton("Clear")
        self.clear_btn.clicked.connect(self._clear_identify)
        self.identify_btn = QPushButton("Identify hashes")
        self.identify_btn.setObjectName("primaryButton")
        self.identify_btn.clicked.connect(self._run_identify)
        btn_row.addStretch(1)
        btn_row.addWidget(self.clear_btn)
        btn_row.addWidget(self.identify_btn)
        id_layout.addLayout(btn_row)

        self.id_table = QTableWidget(0, 4)
        self.id_table.setHorizontalHeaderLabels(["Input hash", "Length", "Ambiguous", "Candidate formats"])
        self.id_table.verticalHeader().setVisible(False)
        self.id_table.setEditTriggers(QTableWidget.NoEditTriggers)
        self.id_table.setAlternatingRowColors(True)
        self.id_table.horizontalHeader().setSectionResizeMode(0, QHeaderView.Interactive)
        self.id_table.horizontalHeader().setStretchLastSection(True)
        id_layout.addWidget(self.id_table, stretch=1)
        self.tabs.addTab(id_tab, "Identify formats")

        # --- Authorized Audit tab ------------------------------------ #
        audit_tab = QWidget()
        audit_layout = QVBoxLayout(audit_tab)
        audit_layout.setContentsMargins(10, 10, 10, 10)
        audit_layout.setSpacing(10)

        info = self._workflow.adapter_info()
        if info["available"]:
            audit_banner = NoticeBanner(
                f"Hashcat available ({info['version'] or 'version unknown'}). "
                "Audits only operate on user-provided files and redact plaintexts by default.",
                kind="ok",
            )
        else:
            audit_banner = NoticeBanner(
                info["error"] or "Hashcat is not installed on PATH. Install it to run local audits.",
                kind="warn",
            )
        audit_layout.addWidget(audit_banner)

        form_box = QGroupBox("Audit job configuration")
        form = QFormLayout(form_box)
        form.setFieldGrowthPolicy(QFormLayout.ExpandingFieldsGrow)

        hf_row = QHBoxLayout()
        self.hash_file_edit = QLineEdit()
        self.hash_file_edit.setPlaceholderText("Path to user-supplied hash file")
        hf_btn = QPushButton("Browse…")
        hf_btn.clicked.connect(lambda: self._browse_file(self.hash_file_edit, "Select hash file"))
        hf_row.addWidget(self.hash_file_edit, stretch=1)
        hf_row.addWidget(hf_btn)
        form.addRow("Hash file:", hf_row)

        wl_row = QHBoxLayout()
        self.wordlist_edit = QLineEdit()
        self.wordlist_edit.setPlaceholderText("Path to wordlist file")
        wl_btn = QPushButton("Browse…")
        wl_btn.clicked.connect(lambda: self._browse_file(self.wordlist_edit, "Select wordlist"))
        wl_row.addWidget(self.wordlist_edit, stretch=1)
        wl_row.addWidget(wl_btn)
        form.addRow("Wordlist:", wl_row)

        self.hash_type_spin = QSpinBox()
        self.hash_type_spin.setRange(0, 99999)
        self.hash_type_spin.setValue(0)
        self.hash_type_spin.setToolTip("Hashcat -m mode (e.g. 0=MD5, 100=SHA1, 1400=SHA256, 3200=bcrypt).")
        form.addRow("Hashcat mode (-m):", self.hash_type_spin)

        self.attack_mode_spin = QSpinBox()
        self.attack_mode_spin.setRange(0, 9)
        self.attack_mode_spin.setValue(0)
        self.attack_mode_spin.setToolTip("Hashcat -a attack mode (0=straight dictionary).")
        form.addRow("Attack mode (-a):", self.attack_mode_spin)

        self.redact_cb = QCheckBox("Redact recovered plaintexts in results (recommended)")
        self.redact_cb.setChecked(True)
        form.addRow(self.redact_cb)

        self.auth_cb = QCheckBox("I confirm I am explicitly authorized to audit these hashes")
        form.addRow(self.auth_cb)

        audit_layout.addWidget(form_box)

        audit_btns = QHBoxLayout()
        self.audit_status = QLabel("Idle")
        self.audit_status.setObjectName("pageSubtitle")
        audit_btns.addWidget(self.audit_status)
        audit_btns.addStretch(1)

        self.cancel_audit_btn = QPushButton("Cancel")
        self.cancel_audit_btn.setEnabled(False)
        self.cancel_audit_btn.clicked.connect(self._cancel_audit)

        self.run_audit_btn = QPushButton("Start audit")
        self.run_audit_btn.setObjectName("dangerButton")
        self.run_audit_btn.setEnabled(info["available"])
        self.run_audit_btn.clicked.connect(self._start_audit)

        audit_btns.addWidget(self.cancel_audit_btn)
        audit_btns.addWidget(self.run_audit_btn)
        audit_layout.addLayout(audit_btns)

        self.audit_output = QPlainTextEdit()
        self.audit_output.setReadOnly(True)
        self.audit_output.setFont(make_mono_font())
        self.audit_output.setPlaceholderText("Audit findings and output will appear here.")
        audit_layout.addWidget(self.audit_output, stretch=1)
        self.tabs.addTab(audit_tab, "Authorized audit")

        root.addWidget(self.tabs, stretch=1)

    @staticmethod
    def _browse_file(target: QLineEdit, title: str) -> None:
        path, _ = QFileDialog.getOpenFileName(target, title, "", "All files (*)")
        if path:
            target.setText(path)

    def _clear_identify(self) -> None:
        self.hash_input.clear()
        self.id_table.setRowCount(0)

    def _run_identify(self) -> None:
        lines = [ln.strip() for ln in self.hash_input.toPlainText().splitlines() if ln.strip()]
        results = identify_hashes(lines)
        self.id_table.setRowCount(len(lines))
        for row, h in enumerate(lines):
            res = results.get(h)
            self.id_table.setItem(row, 0, QTableWidgetItem(h))
            self.id_table.setItem(row, 1, QTableWidgetItem(str(len(h))))
            if res is None:
                self.id_table.setItem(row, 2, QTableWidgetItem("—"))
                self.id_table.setItem(row, 3, QTableWidgetItem("Unrecognized format"))
            else:
                self.id_table.setItem(row, 2, QTableWidgetItem("Yes" if res.is_ambiguous else "No"))
                self.id_table.setItem(row, 3, QTableWidgetItem(", ".join(res.candidates)))

    @property
    def current_task(self) -> str:
        """Describe the background work in progress, if any."""
        return "auditing a hash" if self._active_job_id else ""

    def _start_audit(self) -> None:
        if not self.auth_cb.isChecked():
            QMessageBox.warning(
                self,
                "Authorization required",
                "Confirm that you are authorized to audit these hashes before launching Hashcat.",
            )
            return
        try:
            jid = self._workflow.submit_audit(
                self.hash_file_edit.text().strip(),
                self.wordlist_edit.text().strip(),
                hash_type=self.hash_type_spin.value(),
                attack_mode=self.attack_mode_spin.value(),
                authorized=True,
                redact_secrets=self.redact_cb.isChecked(),
            )
        except Exception as exc:
            QMessageBox.warning(self, "Cannot start audit", str(exc))
            return

        self._active_job_id = jid
        self.run_audit_btn.setEnabled(False)
        self.cancel_audit_btn.setEnabled(True)
        self.audit_status.setText(f"Running audit job {jid[:8]}…")

    def _cancel_audit(self) -> None:
        if self._active_job_id:
            self._workflow.cancel_job(self._active_job_id)
            self.audit_status.setText("Cancellation requested…")

    def _on_audit_completed(self, job_id: str, result) -> None:
        if job_id != self._active_job_id:
            return
        self._active_job_id = None
        self.run_audit_btn.setEnabled(self._workflow.is_adapter_available())
        self.cancel_audit_btn.setEnabled(False)
        job = self._workflow.get_job(job_id)
        status = job.status if job else "completed"
        self.audit_status.setText(f"Job finished: {status}")
        if result is not None:
            self.audit_output.setPlainText(json.dumps(result, indent=2, default=str))
        elif job and job.error:
            self.audit_output.setPlainText(f"Error: {job.error}")

    def _on_audit_failed(self, job_id: str, error: str) -> None:
        if job_id != self._active_job_id:
            return
        self._active_job_id = None
        self.run_audit_btn.setEnabled(self._workflow.is_adapter_available())
        self.cancel_audit_btn.setEnabled(False)
        self.audit_status.setText("Failed")
        self.audit_output.setPlainText(f"Audit failed: {error}")

    def _on_audit_cancelled(self, job_id: str) -> None:
        if job_id != self._active_job_id:
            return
        self._active_job_id = None
        self.run_audit_btn.setEnabled(self._workflow.is_adapter_available())
        self.cancel_audit_btn.setEnabled(False)
        self.audit_status.setText("Cancelled")
