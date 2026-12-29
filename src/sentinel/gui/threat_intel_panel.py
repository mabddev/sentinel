"""Threat Intelligence & local Tor relay matching panel for SENTINEL.

Delegates all import, matching, and optional VirusTotal enrichment to
:mod:`sentinel.modules.intelligence`.  Local matching is strictly offline;
VirusTotal enrichment is manual, consent-gated, cached, and rate-limited.
"""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from PySide6.QtCore import Signal
from PySide6.QtWidgets import (
    QCheckBox,
    QFileDialog,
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
from sentinel.core.logging import get_logger
from sentinel.core.session_keys import set_key
from sentinel.gui.widgets import NoticeBanner, PageHeader, make_table, severity_item
from sentinel.modules.intelligence import IntelligenceService, VirusTotalAdapter
from sentinel.modules.intelligence.virustotal import EnrichmentResult, hash_file

log = get_logger(__name__)

_DATE_FIELDS = {"last_analysis_date", "created", "first_submitted"}


class ThreatIntelPanel(QWidget):
    """Local IOC datasets, Tor exit-relay snapshots, and offline matching."""

    data_changed = Signal()

    def __init__(self, db_path: Path, job_manager: Optional[JobManager] = None, parent=None):
        super().__init__(parent)
        self._db_path = Path(db_path)
        self._job_manager = job_manager or JobManager(max_concurrent=2, parent=self)
        self._service = IntelligenceService(self._db_path)
        self._vt = VirusTotalAdapter(self._db_path)
        self._vt_job_id: Optional[str] = None
        self._job_manager.job_completed.connect(self._on_vt_completed)
        self._job_manager.job_failed.connect(self._on_vt_failed)
        self._job_manager.job_cancelled.connect(self._on_vt_cancelled)
        self._vt_results: list[EnrichmentResult] = []
        self._hash_job_id: Optional[str] = None
        self._setup_ui()
        self.refresh()

    def _setup_ui(self) -> None:
        root = QVBoxLayout(self)
        root.setContentsMargins(20, 18, 20, 16)
        root.setSpacing(10)

        header = PageHeader(
            "Threat Intelligence",
            "Import local Tor relay snapshots and IOC lists, then match them against stored evidence offline.",
        )
        self.import_tor_btn = QPushButton("Import Tor relay list…")
        self.import_tor_btn.clicked.connect(self._import_tor_dialog)
        self.import_ioc_btn = QPushButton("Import IOC list…")
        self.import_ioc_btn.clicked.connect(self._import_ioc_dialog)
        self.match_btn = QPushButton("Run local match")
        self.match_btn.setObjectName("primaryButton")
        self.match_btn.clicked.connect(self.run_local_match)

        header.add_action(self.import_tor_btn)
        header.add_action(self.import_ioc_btn)
        header.add_action(self.match_btn)
        root.addWidget(header)

        self.banner = NoticeBanner(
            "Offline matching is active. VirusTotal enrichment is optional and manual: "
            "no indicator leaves this machine unless you explicitly consent below.",
            kind="info",
        )
        root.addWidget(self.banner)

        self.tabs = QTabWidget()

        self.matches_table = self._make_table(["Matched value", "Match type", "Source file", "Reference", "Timestamp"])
        self.tabs.addTab(self.matches_table, "IOC Matches")

        self.tor_matches_table = self._make_table(
            ["Matched IP", "Match type", "Source file", "Reference", "Timestamp"]
        )
        self.tabs.addTab(self.tor_matches_table, "Tor Matches")

        self.ioc_table = self._make_table(["Type", "Value", "Confidence", "Source", "Dataset"])
        self.tabs.addTab(self.ioc_table, "IOC indicators")

        self.tor_table = self._make_table(["IP address", "Exit relay", "Nickname", "Snapshot date", "Source"])
        self.tabs.addTab(self.tor_table, "Tor relays")

        # --- Optional opt-in VirusTotal enrichment ---------------------- #
        vt_tab = QWidget()
        vt_layout = QVBoxLayout(vt_tab)
        vt_layout.setContentsMargins(10, 10, 10, 10)
        vt_layout.setSpacing(8)
        vt_layout.addWidget(
            NoticeBanner(
                "A lookup tells VirusTotal which addresses, domains, links, or file hashes you are checking. "
                "Files are never uploaded: only their SHA-256 is sent.",
                kind="warn",
            )
        )
        key_row = QHBoxLayout()
        self.vt_key_edit = QLineEdit()
        self.vt_key_edit.setEchoMode(QLineEdit.Password)
        self.vt_key_btn = QPushButton("Use key")
        self.vt_key_btn.clicked.connect(self._use_vt_key)
        self.vt_key_edit.returnPressed.connect(self._use_vt_key)
        key_row.addWidget(QLabel("API key:"))
        key_row.addWidget(self.vt_key_edit, stretch=1)
        key_row.addWidget(self.vt_key_btn)
        vt_layout.addLayout(key_row)

        vt_form = QHBoxLayout()
        self.vt_indicator_edit = QLineEdit()
        self.vt_indicator_edit.setPlaceholderText("IP, domain, URL, or file hash; separate several with spaces")
        self.vt_indicator_edit.returnPressed.connect(self._start_vt_lookup)
        self.vt_file_btn = QPushButton("Hash a file…")
        self.vt_file_btn.setToolTip("Calculates the file's SHA-256 here and fills it in.")
        self.vt_file_btn.clicked.connect(self._hash_file_dialog)
        self.vt_lookup_btn = QPushButton("Look up")
        self.vt_lookup_btn.setObjectName("primaryButton")
        self.vt_lookup_btn.clicked.connect(self._start_vt_lookup)
        self.vt_cancel_btn = QPushButton("Stop")
        self.vt_cancel_btn.setEnabled(False)
        self.vt_cancel_btn.clicked.connect(self._cancel_vt)
        for widget in (self.vt_indicator_edit, self.vt_file_btn, self.vt_lookup_btn, self.vt_cancel_btn):
            vt_form.addWidget(widget, stretch=int(widget is self.vt_indicator_edit))
        vt_layout.addLayout(vt_form)
        self.vt_consent_cb = QCheckBox("I consent to sending these indicators to VirusTotal")
        vt_layout.addWidget(self.vt_consent_cb)

        self.vt_status = QLabel("No external lookup requested.")
        self.vt_status.setObjectName("pageSubtitle")
        self.vt_status.setWordWrap(True)
        vt_layout.addWidget(self.vt_status)
        self.vt_table = make_table(
            ["Indicator", "Verdict", "Malicious", "Suspicious", "Harmless", "Undetected", "Source"], stretch=0
        )
        self.vt_table.itemSelectionChanged.connect(self._show_vt_detail)
        self.vt_detail = QPlainTextEdit()
        self.vt_detail.setReadOnly(True)
        self.vt_detail.setPlaceholderText("Select a result to see which engines flagged it and other details.")
        self._show_key_state()
        vt_layout.addWidget(self.vt_table, stretch=3)
        vt_layout.addWidget(self.vt_detail, stretch=2)
        self.tabs.addTab(vt_tab, "VirusTotal")

        root.addWidget(self.tabs, stretch=1)

    @staticmethod
    def _make_table(headers: list[str]) -> QTableWidget:
        table = QTableWidget(0, len(headers))
        table.setHorizontalHeaderLabels(headers)
        table.verticalHeader().setVisible(False)
        table.setEditTriggers(QTableWidget.NoEditTriggers)
        table.setAlternatingRowColors(True)
        table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeToContents)
        table.horizontalHeader().setStretchLastSection(True)
        return table

    def set_db_path(self, db_path: Path) -> None:
        self._db_path = Path(db_path)
        self._service = IntelligenceService(self._db_path)
        self._vt = VirusTotalAdapter(self._db_path)
        self.refresh()

    def _import_tor_dialog(self) -> None:
        path, _ = QFileDialog.getOpenFileName(
            self, "Import Tor relay IP list", "", "Text/CSV (*.txt *.csv);;All files (*)"
        )
        if path:
            self.import_tor_file(Path(path))

    def import_tor_file(self, file_path: Path) -> int:
        count = self._service.import_tor_file(file_path)
        self.banner.set_notice(f"Imported {count} Tor exit relay IPs from {file_path.name}.", kind="ok")
        self.refresh()
        self.data_changed.emit()
        return count

    def _import_ioc_dialog(self) -> None:
        path, _ = QFileDialog.getOpenFileName(
            self, "Import local IOC list (CSV or plain text)", "", "CSV/Text (*.csv *.txt);;All files (*)"
        )
        if path:
            self.import_ioc_file(Path(path))

    def import_ioc_file(self, file_path: Path) -> int:
        count = self._service.import_ioc_file(file_path)
        self.banner.set_notice(f"Imported {count} IOC indicators from {file_path.name}.", kind="ok")
        self.refresh()
        self.data_changed.emit()
        return count

    def run_local_match(self) -> int:
        """Run offline IOC and Tor relay matching; returns IOC match count."""
        if not self._db_path.exists():
            self.banner.set_notice("Database not initialized yet.", kind="warn")
            return 0
        summary = self._service.run_local_match()
        self.banner.set_notice(
            f"Local match complete: {summary.ioc_matches} IOC match(es) and "
            f"{summary.tor_matches} Tor relay sighting(s) stored.",
            kind="ok" if (summary.ioc_matches == 0 and summary.tor_matches == 0) else "warn",
        )
        self.refresh()
        self.data_changed.emit()
        return summary.ioc_matches

    @property
    def current_task(self) -> str:
        """Describe the background work in progress, if any."""
        return "looking up indicators on VirusTotal" if self._vt_job_id else ""

    def prepare_lookup(self, indicator: str) -> None:
        """Fill in an indicator from another page.  Nothing is sent yet."""
        self.vt_indicator_edit.setText(indicator)
        self.vt_consent_cb.setChecked(False)
        self.vt_status.setText("Tick the consent box, then choose Look up.")
        self.tabs.setCurrentWidget(self.vt_table.parentWidget())

    def _use_vt_key(self) -> None:
        set_key(self._vt.api_key_env, self.vt_key_edit.text())
        self.vt_key_edit.clear()
        self._show_key_state()

    def _show_key_state(self) -> None:
        self.vt_key_edit.setPlaceholderText(
            "A key is set. Paste another to replace it."
            if self._vt.is_available()
            else f"Paste your key (forgotten when the app closes) or set {self._vt.api_key_env}"
        )

    def _hash_file_dialog(self) -> None:
        path, _ = QFileDialog.getOpenFileName(self, "Choose a file to hash")
        if path:
            self.vt_status.setText("Calculating the file's SHA-256…")
            self._hash_job_id = self._job_manager.submit(hash_file, Path(path))

    def _start_vt_lookup(self) -> None:
        indicators = self.vt_indicator_edit.text().split()
        if self._vt_job_id is not None:
            return
        if not indicators:
            self.vt_status.setText("Enter an IP, domain, URL, or file hash first.")
            return
        if not self.vt_consent_cb.isChecked():
            self.vt_status.setText("Consent required: no indicator was sent.")
            return
        if not self._vt.is_available():
            self.vt_status.setText(f"Paste an API key above, or set {self._vt.api_key_env}.")
            return
        self._set_vt_busy(True)
        pace = " The free service allows 4 lookups a minute, so this can take a while." if len(indicators) > 1 else ""
        self.vt_status.setText(f"Looking up {len(indicators)} indicator(s)…{pace}")
        self._vt_job_id = self._job_manager.submit(self._vt.lookup_many, indicators, consent=True)

    def _set_vt_busy(self, busy: bool) -> None:
        self.vt_lookup_btn.setEnabled(not busy)
        self.vt_cancel_btn.setEnabled(busy)

    def _cancel_vt(self) -> None:
        if self._vt_job_id:
            self._job_manager.cancel(self._vt_job_id)

    def _on_vt_completed(self, job_id: str, result) -> None:
        if job_id == self._hash_job_id:
            self._hash_job_id = None
            self.vt_indicator_edit.setText(result)
            self.vt_status.setText("File hashed. Tick the consent box, then choose Look up.")
            return
        if job_id != self._vt_job_id:
            return
        self._vt_job_id = None
        self._set_vt_busy(False)
        self._vt_results = result
        errors = [f"{r.indicator}: {r.error}" for r in result if r.error]
        self.vt_status.setText(f"{len(result) - len(errors)} result(s). " + " ".join(errors[:3]))
        self.vt_table.setRowCount(len(result))
        for row, item in enumerate(result):
            counts = [str(item.data.get(k, "")) for k in ("malicious", "suspicious", "harmless", "undetected")]
            source = {"cached": "Saved copy", "ok": "VirusTotal"}.get(item.status, "-")
            self.vt_table.setItem(row, 0, QTableWidgetItem(item.indicator))
            verdict = severity_item({"Malicious": "critical", "Suspicious": "medium"}.get(item.verdict, "info"))
            verdict.setText(item.verdict)
            self.vt_table.setItem(row, 1, verdict)
            for column, text in enumerate([*counts, source], start=2):
                self.vt_table.setItem(row, column, QTableWidgetItem(text))
        if result:
            self.vt_table.selectRow(0)
            self._show_vt_detail()

    def _show_vt_detail(self) -> None:
        rows = {index.row() for index in self.vt_table.selectedIndexes()}
        if not rows or min(rows) >= len(self._vt_results):
            self.vt_detail.clear()
            return
        result = self._vt_results[min(rows)]
        lines = [f"{result.indicator}: {result.verdict}", ""]
        if result.error:
            lines.append(result.error)
        elif result.status == "not_found":
            lines.append("VirusTotal has no report. That is not proof that it is safe.")
        for key, value in result.data.items():
            label = key.replace("_", " ").capitalize()
            if key == "detected_by":
                lines += ["", "Detected by:", *(f"  {engine}: {found}" for engine, found in value.items())]
            elif key in _DATE_FIELDS and isinstance(value, (int, float)):
                lines.append(f"{label}: {datetime.fromtimestamp(value, tz=timezone.utc):%Y-%m-%d %H:%M} UTC")
            elif isinstance(value, list):
                lines.append(f"{label}: {', '.join(map(str, value))}")
            elif value is not None:
                lines.append(f"{label}: {value}")
        self.vt_detail.setPlainText("\n".join(lines))

    def _on_vt_failed(self, job_id: str, error: str) -> None:
        if job_id == self._hash_job_id:
            self._hash_job_id = None
            self.vt_status.setText(f"Could not read the file: {error}")
        elif job_id == self._vt_job_id:
            self._vt_job_id = None
            self._set_vt_busy(False)
            self.vt_status.setText(f"Lookup failed: {error}")

    def _on_vt_cancelled(self, job_id: str) -> None:
        if job_id == self._vt_job_id:
            self._vt_job_id = None
            self._set_vt_busy(False)
            self.vt_status.setText("Stopped. Finished lookups are saved and will load at once next time.")

    def refresh(self) -> None:
        if not self._db_path.exists():
            return
        try:
            matches = self._service.get_matches()
            tor_matches = self._service.get_tor_matches()
            iocs = self._service.get_indicators()
            tors = self._service.get_tor_relays()
            self._fill_table(
                self.matches_table,
                [[m["matched_value"], m["match_type"], m["source_file"], m["record_reference"], m["timestamp"]] for m in matches],
            )
            self._fill_table(
                self.tor_matches_table,
                [[m["matched_value"], m["match_type"], m["source_file"], m["record_reference"], m["timestamp"]] for m in tor_matches],
            )
            self._fill_table(
                self.ioc_table,
                [[i["indicator_type"], i["value"], i["confidence"], i["source"], i["dataset"]] for i in iocs],
            )
            self._fill_table(
                self.tor_table,
                [[t["ip_address"], "Yes" if t["is_exit"] else "No", t["nickname"] or "", t["snapshot_date"], t["source"]] for t in tors],
            )
        except Exception:
            log.debug("Could not refresh threat intel tables", exc_info=True)

    @staticmethod
    def _fill_table(table: QTableWidget, rows: list[list]) -> None:
        table.setRowCount(len(rows))
        for r, vals in enumerate(rows):
            for c, v in enumerate(vals):
                table.setItem(r, c, QTableWidgetItem(str(v or "")))
