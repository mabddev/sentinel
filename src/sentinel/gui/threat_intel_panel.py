"""Threat Intelligence page: online lookups, threat lists, Tor relays, and VirusTotal."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from PySide6.QtCore import Qt, Signal
from PySide6.QtWidgets import (
    QCheckBox,
    QFileDialog,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QMenu,
    QPlainTextEdit,
    QPushButton,
    QSplitter,
    QTableWidget,
    QTableWidgetItem,
    QTabWidget,
    QVBoxLayout,
    QWidget,
)

from sentinel.core.job_manager import JobManager
from sentinel.core.logging import get_logger
from sentinel.core.session_keys import set_key
from sentinel.gui.theme import make_mono_font
from sentinel.gui.widgets import NoticeBanner, PageHeader, make_table, severity_item
from sentinel.modules.detection import DetectionService
from sentinel.modules.intelligence import IntelligenceService, VirusTotalAdapter
from sentinel.modules.intelligence.feeds import FeedService, FeedStatus
from sentinel.modules.intelligence.lookup import SERVICES, LookupReport, look_up
from sentinel.modules.intelligence.text import find_indicators
from sentinel.modules.intelligence.virustotal import EnrichmentResult, hash_file
from sentinel.modules.intelligence.web import WebError

log = get_logger(__name__)

_DATE_FIELDS = {"last_analysis_date", "created", "first_submitted"}


class ThreatIntelPanel(QWidget):
    """Online lookups, threat lists, and matches with stored evidence."""

    data_changed = Signal()
    rules_downloaded = Signal()  # the community rules arrived

    def __init__(
        self, db_path: Path, job_manager: Optional[JobManager] = None, parent=None, *, detection: Optional[DetectionService] = None
    ):
        super().__init__(parent)
        self._detection = detection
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
        self._lookup_job_id: Optional[str] = None
        self._update_job_id: Optional[str] = None
        self._setup_ui()
        self.refresh()

    def _setup_ui(self) -> None:
        root = QVBoxLayout(self)
        root.setContentsMargins(20, 18, 20, 16)
        root.setSpacing(10)

        header = PageHeader(
            "Threat Intelligence",
            "Find out who an address, domain, or file hash belongs to, and check your evidence against known attackers.",
        )
        self.import_btn = QPushButton("Import a list")
        menu = QMenu(self.import_btn)
        menu.addAction("Bad addresses, domains, or hashes…", self._import_ioc_dialog)
        menu.addAction("Tor relays…", self._import_tor_dialog)
        self.import_btn.setMenu(menu)
        self.match_btn = QPushButton("Check my evidence")
        self.match_btn.setToolTip("Compares every address and domain in your logs and captures with the lists.")
        self.match_btn.clicked.connect(self.run_local_match)
        self.update_btn = QPushButton("Update lists")
        self.update_btn.setObjectName("primaryButton")
        self.update_btn.clicked.connect(lambda: self.update_lists())
        for button in (self.import_btn, self.match_btn, self.update_btn):
            header.add_action(button)
        root.addWidget(header)

        self.banner = NoticeBanner("Type an address, domain, link, or file hash below and press Enter.", kind="info")
        root.addWidget(self.banner)

        self.tabs = QTabWidget()
        self.tabs.addTab(self._build_lookup_tab(), "Look up")
        self.tabs.addTab(self._build_text_tab(), "Find in text")
        self.matches_table = self._make_table(["Matched value", "Found in", "Match type", "Source file", "Reference", "Timestamp"])
        self.tabs.addTab(self.matches_table, "Matches in my evidence")

        lists = QSplitter(Qt.Orientation.Vertical)
        self.feeds_table = make_table(["List", "What it contains", "Entries", "Updated (UTC)", "State"], stretch=1)
        self.entries_table = self._make_table(["Type", "Value", "Details", "Source", "List"])
        lists.addWidget(self.feeds_table)
        lists.addWidget(self.entries_table)
        self.tabs.addTab(lists, "Threat lists")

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

    def _build_lookup_tab(self) -> QWidget:
        tab = QWidget()
        layout = QVBoxLayout(tab)
        layout.setContentsMargins(10, 10, 10, 10)
        layout.setSpacing(8)
        row = QHBoxLayout()
        self.lookup_edit = QLineEdit()
        self.lookup_edit.setPlaceholderText("8.8.8.8, example.com, https://example.com/page, or a file hash")
        self.lookup_edit.setClearButtonEnabled(True)
        self.lookup_edit.returnPressed.connect(self.look_up)
        self.lookup_btn = QPushButton("Look up")
        self.lookup_btn.setObjectName("primaryButton")
        self.lookup_btn.clicked.connect(self.look_up)
        self.to_vt_btn = QPushButton("Ask VirusTotal…")
        self.to_vt_btn.setToolTip("Continue on the VirusTotal tab, which needs a free API key.")
        self.to_vt_btn.clicked.connect(self._continue_on_vt)
        row.addWidget(self.lookup_edit, stretch=1)
        row.addWidget(self.lookup_btn)
        row.addWidget(self.to_vt_btn)
        layout.addLayout(row)
        self.lookup_verdict = QLabel("")
        self.lookup_verdict.setObjectName("metricValue")
        self.lookup_verdict.setWordWrap(True)
        layout.addWidget(self.lookup_verdict)
        self.lookup_table = make_table(["What", "Answer"], stretch=1)
        self.lookup_table.setWordWrap(True)
        self.lookup_table.verticalHeader().setSectionResizeMode(QHeaderView.ResizeToContents)
        layout.addWidget(self.lookup_table, stretch=1)
        note = QLabel(f"A lookup sends only what you type, to {SERVICES}. No account is needed.")
        note.setObjectName("pageSubtitle")
        note.setWordWrap(True)
        layout.addWidget(note)
        return tab

    def _build_text_tab(self) -> QWidget:
        tab = QWidget()
        layout = QVBoxLayout(tab)
        layout.setContentsMargins(10, 10, 10, 10)
        layout.setSpacing(8)
        layout.addWidget(QLabel("Paste log lines, an e-mail, or notes to list the addresses, domains, and hashes in them:"))
        self.text_edit = QPlainTextEdit()
        self.text_edit.setFont(make_mono_font())
        self.text_edit.setPlaceholderText("GET https://suspicious.example/path from 192.0.2.10, or 5d41402abc4b2a76b9719d911017c592")
        layout.addWidget(self.text_edit, stretch=1)
        self.text_table = make_table(["Type", "Value", "What it is"], stretch=1)
        self.text_table.cellDoubleClicked.connect(lambda _row, _column: self._look_up_found())
        self.text_table.itemSelectionChanged.connect(
            lambda: self.found_lookup_btn.setEnabled(bool(self.text_table.selectedItems()))
        )
        layout.addWidget(self.text_table, stretch=2)
        bar = QHBoxLayout()
        self.text_status = QLabel("Nothing you paste leaves this computer.")
        self.text_status.setObjectName("pageSubtitle")
        bar.addWidget(self.text_status, stretch=1)
        self.found_lookup_btn = QPushButton("Look up selected")
        self.found_lookup_btn.setEnabled(False)
        self.found_lookup_btn.clicked.connect(self._look_up_found)
        bar.addWidget(self.found_lookup_btn)
        self.text_btn = QPushButton("Find")
        self.text_btn.setObjectName("primaryButton")
        self.text_btn.clicked.connect(self.search_text)
        bar.addWidget(self.text_btn)
        layout.addLayout(bar)
        return tab

    def search_text(self) -> int:
        """List what the pasted text contains."""
        found = find_indicators(self.text_edit.toPlainText())
        self._fill_table(self.text_table, [list(row) for row in found])
        self.text_status.setText(f"{len(found)} found. Double-click one to look it up." if found else "No address, domain, or hash found.")
        return len(found)

    def _look_up_found(self) -> None:
        row = self.text_table.currentRow()
        if row >= 0:
            self.prepare_lookup(self.text_table.item(row, 1).text())
            self.look_up()

    # ------------------------------------------------------------------ #
    # Online lookup
    # ------------------------------------------------------------------ #
    def look_up(self) -> Optional[str]:
        """Look up the value in the box."""
        value = self.lookup_edit.text().strip()
        if not value or self._lookup_job_id:
            return None
        self.tabs.setCurrentIndex(0)
        self.lookup_btn.setEnabled(False)
        self.lookup_verdict.setText(f"Looking up {value}…")
        self.lookup_table.setRowCount(0)
        self._lookup_job_id = self._job_manager.submit(look_up, value, self._db_path)
        return self._lookup_job_id

    def _show_lookup(self, report: LookupReport) -> None:
        self.lookup_verdict.setText(f"{report.value}: {report.verdict}")
        rows = report.facts + [("No answer", problem) for problem in report.problems]
        self.lookup_table.setRowCount(len(rows))
        for r, (what, answer) in enumerate(rows):
            self.lookup_table.setItem(r, 0, QTableWidgetItem(what))
            self.lookup_table.setItem(r, 1, QTableWidgetItem(answer))

    def _continue_on_vt(self) -> None:
        self.vt_indicator_edit.setText(self.lookup_edit.text().strip())
        self.tabs.setCurrentWidget(self.vt_table.parentWidget())

    # ------------------------------------------------------------------ #
    # Threat lists
    # ------------------------------------------------------------------ #
    def update_lists(self, *, only_old: bool = False, with_rules: bool = False) -> Optional[str]:
        """Download the Tor and threat lists, then check stored evidence against them."""
        if self._update_job_id:
            return None
        if only_old and not with_rules and not any(s.is_old for s in FeedService(self._db_path).status()):
            return None
        self.update_btn.setEnabled(False)
        self.banner.set_notice("Updating the Tor and threat lists…", kind="info")
        db_path, detection = self._db_path, self._detection

        def _work(cancel=None):
            statuses = FeedService(db_path).update(only_old=only_old, cancel=cancel)
            IntelligenceService(db_path).run_local_match()
            if with_rules and detection:
                try:
                    detection.rulebook.download_sigma(cancel=cancel)
                    detection.rules_changed()
                    self.rules_downloaded.emit()
                except WebError as exc:
                    log.warning("The community rules were not downloaded: %s", exc)  # tried again later
            return statuses, len(detection.scan_known_addresses()) if detection else 0

        self._update_job_id = self._job_manager.submit(_work)
        return self._update_job_id

    def _on_lists_updated(self, statuses: list[FeedStatus], findings: int) -> None:
        failed = [f"{s.name} ({s.error})" for s in statuses if s.error]
        total = sum(s.entries for s in statuses)
        text = f"{total:,} known addresses are ready."
        text += f" Your evidence contains some of them: see {findings} finding(s) on the Detections page." if findings else ""
        text += f" Not updated: {', '.join(failed)}." if failed else ""
        self.banner.set_notice(text, kind="warn" if failed or findings else "ok")
        self.refresh()
        self._show_feeds(statuses)
        self.data_changed.emit()

    def _show_feeds(self, statuses: list[FeedStatus]) -> None:
        self.feeds_table.setRowCount(len(statuses))
        for r, s in enumerate(statuses):
            state = f"Failed: {s.error}" if s.error else "Not downloaded yet" if not s.updated else "Old" if s.is_old else "Up to date"
            updated = (s.updated or "")[:16].replace("T", " ")
            for c, text in enumerate((s.name, s.meaning, f"{s.entries:,}", updated, state)):
                self.feeds_table.setItem(r, c, QTableWidgetItem(text))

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
        """Compare stored evidence with all lists; returns how many records are on a threat list."""
        if not self._db_path.exists():
            self.banner.set_notice("Database not initialized yet.", kind="warn")
            return 0
        summary = self._service.run_local_match()
        if self._detection:
            self._detection.scan_known_addresses()
        found = summary.ioc_matches + summary.tor_matches
        self.banner.set_notice(
            f"{summary.ioc_matches} record(s) match a threat list and {summary.tor_matches} involve Tor. "
            f"{'They are on the Detections page.' if self._detection else ''}" if found else "Nothing in your evidence is on the lists.",
            kind="warn" if found else "ok",
        )
        self.refresh()
        self.data_changed.emit()
        return summary.ioc_matches

    @property
    def current_task(self) -> str:
        """Describe the background work in progress, if any."""
        if self._vt_job_id or self._lookup_job_id:
            return "looking up indicators online"
        return "updating the threat lists" if self._update_job_id else ""

    def prepare_lookup(self, indicator: str) -> None:
        """Fill in an indicator from another page.  Nothing is sent yet."""
        self.lookup_edit.setText(indicator)
        self.vt_indicator_edit.setText(indicator)
        self.tabs.setCurrentIndex(0)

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
        if job_id == self._lookup_job_id:
            self._lookup_job_id = None
            self.lookup_btn.setEnabled(True)
            self._show_lookup(result)
            return
        if job_id == self._update_job_id:
            self._update_job_id = None
            self.update_btn.setEnabled(True)
            self._on_lists_updated(*result)
            return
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
        if job_id == self._lookup_job_id:
            self._lookup_job_id = None
            self.lookup_btn.setEnabled(True)
            self.lookup_verdict.setText(f"The lookup failed: {error}")
        elif job_id == self._update_job_id:
            self._update_job_id = None
            self.update_btn.setEnabled(True)
            self.banner.set_notice(f"The lists could not be updated: {error}", kind="danger")
        elif job_id == self._hash_job_id:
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
            self._show_feeds(FeedService(self._db_path).status())
            matches = [("Threat list", m) for m in self._service.get_matches()]
            matches += [("Tor list", m) for m in self._service.get_tor_matches()]
            matches.sort(key=lambda pair: pair[1]["timestamp"] or "", reverse=True)
            self._fill_table(
                self.matches_table,
                [[m["matched_value"], where, m["match_type"], m["source_file"], m["record_reference"], m["timestamp"]] for where, m in matches],
            )
            entries = [
                [i["indicator_type"], i["value"], f"Confidence: {i['confidence']}" if i["confidence"] else "", i["source"], i["dataset"]]
                for i in self._service.get_indicators()
            ]
            entries += [
                ["Tor", t["ip_address"], f"{'Exit relay' if t['is_exit'] else 'Relay'} {t['nickname'] or ''}".strip(), t["source"],
                 f"Tor relays {t['snapshot_date'] or ''}".strip()]
                for t in self._service.get_tor_relays()
            ]
            self._fill_table(self.entries_table, entries)
        except Exception:
            log.debug("Could not refresh threat intel tables", exc_info=True)

    @staticmethod
    def _fill_table(table: QTableWidget, rows: list[list]) -> None:
        table.setRowCount(len(rows))
        for r, vals in enumerate(rows):
            for c, v in enumerate(vals):
                table.setItem(r, c, QTableWidgetItem(str(v or "")))
