"""Threat Intelligence & local Tor relay matching panel for SENTINEL.

Delegates all import, matching, and optional VirusTotal enrichment to
:mod:`sentinel.modules.intelligence`.  Local matching is strictly offline;
VirusTotal enrichment is manual, consent-gated, cached, and rate-limited.
"""

from __future__ import annotations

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
    QPushButton,
    QTableWidget,
    QTableWidgetItem,
    QTabWidget,
    QVBoxLayout,
    QWidget,
)

from sentinel.core.job_manager import JobManager
from sentinel.core.logging import get_logger
from sentinel.gui.widgets import NoticeBanner, PageHeader
from sentinel.modules.intelligence import IntelligenceService, VirusTotalAdapter

log = get_logger(__name__)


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
                "Sending an indicator to VirusTotal discloses that single IOC to a third party. "
                "Requires SENTINEL_VT_KEY in your environment and explicit consent; responses are cached locally.",
                kind="warn",
            )
        )
        vt_form = QHBoxLayout()
        self.vt_indicator_edit = QLineEdit()
        self.vt_indicator_edit.setPlaceholderText("Single IP, domain, or file hash to look up")
        self.vt_consent_cb = QCheckBox("I consent to send this indicator to VirusTotal")
        self.vt_lookup_btn = QPushButton("Look up (consent required)")
        self.vt_lookup_btn.clicked.connect(self._start_vt_lookup)
        vt_form.addWidget(self.vt_indicator_edit, stretch=2)
        vt_form.addWidget(self.vt_consent_cb, stretch=2)
        vt_form.addWidget(self.vt_lookup_btn)
        vt_layout.addLayout(vt_form)

        self.vt_status = QLabel("No external lookup requested.")
        self.vt_status.setObjectName("pageSubtitle")
        vt_layout.addWidget(self.vt_status)
        self.vt_table = self._make_table(["Result", "Malicious", "Suspicious", "Harmless", "Undetected", "Cached"])
        vt_layout.addWidget(self.vt_table, stretch=1)
        self.tabs.addTab(vt_tab, "VirusTotal (opt-in)")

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

    def _start_vt_lookup(self) -> None:
        indicator = self.vt_indicator_edit.text().strip()
        if not indicator:
            self.vt_status.setText("Enter a single IP, domain, or file hash first.")
            return
        if not self.vt_consent_cb.isChecked():
            self.vt_status.setText("Consent required: no indicator was sent.")
            return
        if not self._vt.is_available():
            self.vt_status.setText(f"Set {self._vt.api_key_env} in your environment before requesting enrichment.")
            return
        self.vt_lookup_btn.setEnabled(False)
        self.vt_status.setText("Requesting VirusTotal enrichment in background…")
        self._vt_job_id = self._job_manager.submit(self._vt.lookup, indicator, consent=True)

    def _on_vt_completed(self, job_id: str, result) -> None:
        if job_id != self._vt_job_id:
            return
        self._vt_job_id = None
        self.vt_lookup_btn.setEnabled(True)
        if result.error:
            self.vt_status.setText(f"Lookup failed: {result.error}")
            return
        d = result.data
        self.vt_status.setText(f"{result.status.capitalize()} result for {result.indicator}")
        self._fill_table(
            self.vt_table,
            [[
                result.indicator,
                str(d.get("malicious", "")),
                str(d.get("suspicious", "")),
                str(d.get("harmless", "")),
                str(d.get("undetected", "")),
                "Yes" if result.cached else "No",
            ]],
        )

    def _on_vt_failed(self, job_id: str, error: str) -> None:
        if job_id != self._vt_job_id:
            return
        self._vt_job_id = None
        self.vt_lookup_btn.setEnabled(True)
        self.vt_status.setText(f"Lookup failed: {error}")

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
