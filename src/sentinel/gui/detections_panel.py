"""Detections workspace: review suspicious activity found in logs and captures."""

from __future__ import annotations

import csv
import json
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from PySide6.QtCore import Qt, Signal
from PySide6.QtGui import QGuiApplication
from PySide6.QtWidgets import (
    QComboBox,
    QFileDialog,
    QHBoxLayout,
    QInputDialog,
    QLabel,
    QLineEdit,
    QMenu,
    QMessageBox,
    QPlainTextEdit,
    QPushButton,
    QSplitter,
    QTableWidget,
    QTableWidgetItem,
    QTabWidget,
    QVBoxLayout,
    QWidget,
)

from sentinel.core.database import get_connection
from sentinel.core.errors import explain_error
from sentinel.core.job_manager import JobManager
from sentinel.core.logging import get_logger
from sentinel.core.parser_registry import sha256_file
from sentinel.core import query
from sentinel.core.query import FINDING_FIELDS, around, parse
from sentinel.gui.rule_dialogs import CustomRuleDialog, ExceptionDialog, FindingDialog
from sentinel.gui.search_widgets import SavedSearches, search_help
from sentinel.gui.theme import make_mono_font
from sentinel.gui.widgets import NoticeBanner, PageHeader, make_table, severity_item
from sentinel.models.finding import Finding
from sentinel.modules.correlation.navigator import navigator_layer
from sentinel.modules.correlation.report_data import load_findings
from sentinel.modules.detection import ALL_RULES, DetectionService
from sentinel.modules.detection.coverage import MISSED
from sentinel.modules.detection.decode import decoded_parts
from sentinel.modules.detection.demo import write_demo_evidence
from sentinel.modules.detection.response import advice_text
from sentinel.modules.detection.rulebook import EXCEPTION_FIELDS, CustomRule, ExceptionEntry, ImportResult
from sentinel.modules.detection.service import STATUSES, save_finding
from sentinel.modules.logs.importer import LogImporter
from sentinel.modules.logs.preset import build_default_registry
from sentinel.modules.network.extraction import is_private_ip, normalize_ip

log = get_logger(__name__)

_LEVELS = ("critical", "high", "medium", "low", "info")
_COLUMNS = ("Severity", "Finding", "ATT&CK", "Source IP", "Time (UTC)", "File", "Status")
_EXPORT_FIELDS = (
    "severity", "confidence", "title", "explanation", "interpretation", "timestamp",
    "source_file", "record_reference", "detection_rule", "status", "note",
)


def _csv_safe(value: object) -> str:
    """Stop a spreadsheet from running evidence text as a formula."""
    text = "" if value is None else str(value)
    return f"'{text}" if text.startswith(("=", "+", "-", "@", "\t", "\r")) else text


class DetectionsPanel(QWidget):
    """Lists findings from the detection rules and records review decisions."""

    data_changed = Signal()
    evidence_changed = Signal()  # logs or captures were added or removed
    capture_requested = Signal(object)  # Path of a capture to open
    lookup_requested = Signal(str)  # indicator to look up online
    REMEMBERED = ("severity_combo", "status_combo", "search")
    events_requested = Signal(str)  # a search for the Log Analyzer
    explain_requested = Signal(str, str)  # AI prompt, finding ID

    def __init__(self, service: DetectionService, job_manager: Optional[JobManager] = None, parent=None):
        super().__init__(parent)
        self._service = service
        self._job_manager = job_manager or JobManager(max_concurrent=2, parent=self)
        self._job_id: Optional[str] = None
        self._demo_capture: Optional[Path] = None
        self._rows: list[dict] = []
        self._visible: list[dict] = []
        self._job_manager.job_completed.connect(self._on_job_completed)
        self._job_manager.job_failed.connect(self._on_job_failed)
        self._job_manager.job_cancelled.connect(self._on_job_cancelled)
        self._rule_names: dict[str, str] = {}
        self._exceptions: list[ExceptionEntry] = []
        self._setup_ui()
        self.refresh_rules()
        self.refresh()

    # ------------------------------------------------------------------ #
    # Layout
    # ------------------------------------------------------------------ #
    def _setup_ui(self) -> None:
        root = QVBoxLayout(self)
        root.setContentsMargins(20, 18, 20, 16)
        root.setSpacing(10)

        header = PageHeader("Detections", "Suspicious activity found in your logs and packet captures.")
        self.demo_btn = QPushButton("Load demo evidence")
        self.demo_btn.setToolTip("Creates synthetic logs and a capture of a staged attack, then scans them.")
        self.demo_btn.clicked.connect(self.load_demo)
        self.scan_btn = QPushButton("Scan all evidence")
        self.scan_btn.setObjectName("primaryButton")
        self.scan_btn.clicked.connect(self.scan)
        self.add_btn = QPushButton("Add finding…")
        self.add_btn.setToolTip("Record something you noticed yourself.")
        self.add_btn.clicked.connect(self._add_finding)
        header.add_action(self.add_btn)
        header.add_action(self.demo_btn)
        header.add_action(self.scan_btn)
        root.addWidget(header)

        self.banner = NoticeBanner(
            "Import a log or open a capture and it is scanned automatically. Findings are leads to check, not proof.",
            kind="info",
        )
        root.addWidget(self.banner)

        self.tabs = QTabWidget()
        self.tabs.addTab(self._build_findings_tab(), "Findings")
        self.techniques_table = make_table(["Technique", "Name", "Findings", "Highest severity"], stretch=1)
        techniques_tab = QWidget()
        techniques_layout = QVBoxLayout(techniques_tab)
        techniques_layout.setContentsMargins(8, 8, 8, 8)
        techniques_layout.addWidget(self.techniques_table)
        self.missed_btn = QPushButton("What SENTINEL can miss…")
        self.missed_btn.clicked.connect(self._show_missed)
        techniques_layout.addWidget(self.missed_btn, alignment=Qt.AlignLeft)
        self.tabs.addTab(techniques_tab, "ATT&&CK techniques")
        self.techniques_table.setToolTip("Double-click a technique to see its findings.")
        self.techniques_table.cellDoubleClicked.connect(self._show_technique)
        self.rules_tab = QSplitter(Qt.Orientation.Vertical)
        self.rules_tab.addWidget(self._build_rules_part())
        self.rules_tab.addWidget(self._build_exceptions_part())
        self.rules_tab.setStretchFactor(0, 3)
        self.rules_tab.setStretchFactor(1, 1)
        self.tabs.addTab(self.rules_tab, "Rules")
        root.addWidget(self.tabs, stretch=1)

    def _build_findings_tab(self) -> QWidget:
        tab = QWidget()
        layout = QVBoxLayout(tab)
        layout.setContentsMargins(8, 8, 8, 8)
        layout.setSpacing(8)

        bar = QHBoxLayout()
        self.search = QLineEdit()
        self.search.setPlaceholderText("Filter, for example: ip:203.0.113.66 -scan after:2026-01-15")
        self.search.setToolTip(search_help(FINDING_FIELDS))
        self.search.setClearButtonEnabled(True)
        self.search.textChanged.connect(self._apply_filter)
        self.severity_combo = QComboBox()
        self.severity_combo.addItem("All severities", "")
        for level in _LEVELS:
            self.severity_combo.addItem(level.capitalize(), level)
        self.severity_combo.setSizeAdjustPolicy(QComboBox.SizeAdjustPolicy.AdjustToContents)
        self.severity_combo.currentIndexChanged.connect(self._apply_filter)
        self.status_combo = QComboBox()
        self.status_combo.addItem("Open", "open")
        self.status_combo.addItem("All statuses", "")
        for status in STATUSES:
            self.status_combo.addItem(status.capitalize(), status)
        self.status_combo.setToolTip("Open means not dismissed.")
        self.status_combo.currentIndexChanged.connect(self._apply_filter)
        bar.addWidget(self.search, stretch=1)
        bar.addWidget(self.severity_combo)
        bar.addWidget(self.status_combo)
        self.saved_searches = SavedSearches(self.search, "findings", ("technique:T1110", "severity:critical", "status:confirmed", "-dns"))
        bar.addWidget(self.saved_searches)
        layout.addLayout(bar)

        splitter = QSplitter(Qt.Orientation.Vertical)
        self.table = make_table(list(_COLUMNS), stretch=1)
        self.table.itemSelectionChanged.connect(self._show_detail)
        splitter.addWidget(self.table)
        self.detail = QPlainTextEdit()
        self.detail.setReadOnly(True)
        self.detail.setFont(make_mono_font())
        self.detail.setPlaceholderText("Select a finding to see the evidence and what it may mean.")
        splitter.addWidget(self.detail)
        splitter.setStretchFactor(0, 1)
        splitter.setStretchFactor(1, 1)
        splitter.setSizes([300, 300])
        layout.addWidget(splitter, stretch=1)

        actions = QHBoxLayout()
        self.count_label = QLabel("")
        self.count_label.setObjectName("pageSubtitle")
        actions.addWidget(self.count_label)
        actions.addStretch(1)
        self.action_buttons: list[QPushButton] = []
        for label, handler, tip in (
            ("Confirm", lambda: self._set_status("confirmed"), "Mark as a real problem."),
            ("Dismiss", lambda: self._set_status("dismissed"), "Hide it; later scans keep it hidden."),
            ("Note…", self._edit_note, "Write down what you found out. It is part of the report."),
        ):
            button = QPushButton(label)
            button.setToolTip(tip)
            button.clicked.connect(lambda _checked=False, h=handler: h())
            self.action_buttons.append(button)
            actions.addWidget(button)
        self.more_btn = QPushButton("More")
        more = QMenu(self.more_btn)
        for label, handler in (
            ("Copy next steps", self._copy_steps),
            ("Show the events around it", self._show_events),
            ("Look up address online", self._request_lookup),
            ("Explain with AI…", self._request_explanation),
            ("Ignore findings like this…", lambda: self._add_exception(self.current_finding())),
        ):
            more.addAction(label, handler)
        self.more_btn.setMenu(more)
        self.action_buttons.append(self.more_btn)
        actions.addWidget(self.more_btn)
        self.export_btn = QPushButton("Export")
        exports = QMenu(self.export_btn)
        exports.setToolTipsVisible(True)
        exports.addAction("Findings shown (CSV)…", self._export_dialog)
        exports.addAction("Layer for the ATT&&CK Navigator (JSON)…", self._export_layer_dialog)
        self.export_btn.setMenu(exports)
        actions.addWidget(self.export_btn)
        layout.addLayout(actions)
        return tab

    def _build_rules_part(self) -> QWidget:
        tab = QWidget()
        layout = QVBoxLayout(tab)
        layout.setContentsMargins(8, 8, 8, 8)
        self.rules_table = make_table(["Rule", "Name", "Looks in", "ATT&CK", "State", "What a match may mean"], stretch=5)
        self.rules_table.setSelectionMode(QTableWidget.ExtendedSelection)
        self.rules_table.itemSelectionChanged.connect(self._update_rule_buttons)
        layout.addWidget(self.rules_table, stretch=1)
        bar = QHBoxLayout()
        self.new_rule_btn = QPushButton("New rule…")
        self.new_rule_btn.clicked.connect(lambda: self._edit_rule())
        self.import_rules_btn = QPushButton("Import Sigma rules…")
        self.import_rules_btn.setToolTip("Choose .yml rule files, or a ZIP such as a release from github.com/SigmaHQ/sigma.")
        self.import_rules_btn.clicked.connect(self._import_sigma_dialog)
        self.toggle_rule_btn = QPushButton("Turn off")
        self.toggle_rule_btn.clicked.connect(self._toggle_rules)
        self.edit_rule_btn = QPushButton("Edit…")
        self.edit_rule_btn.clicked.connect(self._edit_selected_rule)
        self.remove_rule_btn = QPushButton("Remove")
        self.remove_rule_btn.clicked.connect(self._remove_rules)
        self.download_rules_btn = QPushButton("Download community rules")
        self.download_rules_btn.setToolTip("Adds thousands of free rules of the Sigma and Hayabusa projects. Finds more attacks; scans take longer.")
        self.download_rules_btn.clicked.connect(self.download_sigma)
        for button in (self.new_rule_btn, self.download_rules_btn, self.import_rules_btn):
            bar.addWidget(button)
        bar.addStretch(1)
        for button in (self.toggle_rule_btn, self.edit_rule_btn, self.remove_rule_btn):
            bar.addWidget(button)
        layout.addLayout(bar)
        return tab

    def _build_exceptions_part(self) -> QWidget:
        tab = QWidget()
        layout = QVBoxLayout(tab)
        layout.setContentsMargins(8, 8, 8, 8)
        self.exceptions_label = QLabel("")
        layout.addWidget(self.exceptions_label)
        self.exceptions_table = make_table(["Rule", "Ignored when the", "Is", "Reason"], stretch=3)
        self.exceptions_table.itemSelectionChanged.connect(
            lambda: self.remove_exception_btn.setEnabled(bool(self.exceptions_table.selectedItems()))
        )
        layout.addWidget(self.exceptions_table, stretch=1)
        bar = QHBoxLayout()
        self.add_exception_btn = QPushButton("Add exception…")
        self.add_exception_btn.clicked.connect(lambda: self._add_exception())
        self.remove_exception_btn = QPushButton("Remove")
        self.remove_exception_btn.setEnabled(False)
        self.remove_exception_btn.clicked.connect(self._remove_exception)
        bar.addWidget(self.add_exception_btn)
        bar.addStretch(1)
        bar.addWidget(self.remove_exception_btn)
        layout.addLayout(bar)
        return tab

    # ------------------------------------------------------------------ #
    # Rules and exceptions
    # ------------------------------------------------------------------ #
    def refresh_rules(self) -> None:
        """Show the built-in rules, the user's rules, and the exceptions."""
        rules = self._service.rules()
        listed = [(r.as_rule(), "logs") for r in rules.custom]
        listed += [(r, "logs, network" if r.source == "both" else r.source) for r in ALL_RULES.values()]
        rows = [(r.rule_id, r.name, looks_in, r.technique, r.meaning) for r, looks_in in listed]
        rows += [(r.rule_id, r.title, r.looks_in, r.technique, r.meaning) for r in rules.sigma]
        off = {e.rule_id for e in rules.exceptions if not e.value}
        self._rule_names = {row[0]: row[1] for row in rows}
        self.rules_table.setRowCount(len(rows))
        for r, (rule_id, name, looks_in, technique, meaning) in enumerate(rows):
            state = "Off" if rule_id in off else "On"
            for c, text in enumerate((rule_id, name, looks_in, technique, state, meaning)):
                item = QTableWidgetItem(text)
                item.setToolTip(text)
                self.rules_table.setItem(r, c, item)
        self.tabs.setTabText(self.tabs.indexOf(self.rules_tab), f"Rules ({len(rows)})")
        self._exceptions = [e for e in rules.exceptions if e.value]
        self.exceptions_table.setRowCount(len(self._exceptions))
        for r, entry in enumerate(self._exceptions):
            rule = self._rule_names.get(entry.rule_id, entry.rule_id) or "Every rule"
            for c, text in enumerate((rule, EXCEPTION_FIELDS.get(entry.field, entry.field), entry.value, entry.note)):
                self.exceptions_table.setItem(r, c, QTableWidgetItem(text))
        self.exceptions_label.setText(f"Exceptions ({len(self._exceptions)}): findings that are left out on purpose")
        self._update_rule_buttons()

    def _rules_edited(self, notice: str) -> None:
        self._service.rules_changed()
        self.refresh_rules()
        self.refresh()
        self.banner.set_notice(notice, kind="ok")
        self.data_changed.emit()

    def _selected_rules(self) -> list[str]:
        return [self.rules_table.item(i.row(), 0).text() for i in self.rules_table.selectionModel().selectedRows()]

    def _update_rule_buttons(self) -> None:
        chosen = self._selected_rules()
        self.toggle_rule_btn.setEnabled(bool(chosen))
        self.toggle_rule_btn.setText("Turn on" if chosen and self._service.rules().is_off(chosen[0]) else "Turn off")
        self.edit_rule_btn.setEnabled(len(chosen) == 1 and chosen[0].startswith("SEN-C-"))
        self.remove_rule_btn.setEnabled(bool(chosen) and not any(r in ALL_RULES for r in chosen))

    def _edit_selected_rule(self) -> None:
        chosen = self._selected_rules()
        rule = next((r for r in self._service.rules().custom if [r.rule_id] == chosen), None)
        if rule:
            self._edit_rule(rule)

    def _edit_rule(self, rule: Optional[CustomRule] = None) -> None:
        dialog = CustomRuleDialog(rule, parent=self)
        if dialog.exec():
            self._service.rulebook.save_custom(dialog.rule())
            self._rules_edited("Rule saved. Press Scan all evidence to use it on evidence you already imported.")

    def _toggle_rules(self) -> None:
        chosen = self._selected_rules()
        turn_on = bool(chosen) and self._service.rules().is_off(chosen[0])
        for rule_id in chosen:
            self._service.rulebook.turn_rule(rule_id, turn_on)
        self._rules_edited(
            f"{len(chosen)} rule(s) turned {'on. Press Scan all evidence to use them again.' if turn_on else 'off.'}"
        )

    def _remove_rules(self) -> None:
        chosen = self._selected_rules()
        question = f"Remove {len(chosen)} rule(s) and their findings that you have not reviewed?"
        if QMessageBox.question(self, "Remove rules", question) == QMessageBox.Yes:
            self._service.rulebook.remove_rules(chosen)
            self._rules_edited(f"{len(chosen)} rule(s) removed.")

    def _import_sigma_dialog(self) -> None:
        path, _ = QFileDialog.getOpenFileName(self, "Import Sigma rules", "", "Sigma rules (*.yml *.yaml *.zip);;All files (*)")
        if path:
            self.import_sigma(Path(path))

    def download_sigma(self) -> Optional[str]:
        """Get the rules of the Sigma and Hayabusa projects in the background."""
        return self._start(lambda cancel=None: self._service.rulebook.download_sigma(cancel=cancel), "Downloading community rules…")

    def import_sigma(self, path: Path) -> Optional[str]:
        """Import rules from a file, folder, or ZIP archive in the background."""
        book = self._service.rulebook
        return self._start(lambda cancel=None: book.import_sigma(path, cancel=cancel), "Importing Sigma rules…")

    def _add_exception(self, finding: Optional[dict] = None) -> None:
        dialog = ExceptionDialog(self._rule_names, finding, parent=self)
        if dialog.exec():
            hidden = self._service.rulebook.add_exception(dialog.entry())
            self._rules_edited(f"Exception saved. {hidden} finding(s) removed.")

    def _remove_exception(self) -> None:
        row = self.exceptions_table.currentRow()
        if 0 <= row < len(self._exceptions):
            self._service.rulebook.remove_exception(self._exceptions[row].entry_id)
            self._rules_edited("Exception removed. Press Scan all evidence to bring its findings back.")

    # ------------------------------------------------------------------ #
    # Data
    # ------------------------------------------------------------------ #
    def refresh(self) -> None:
        """Reload findings from the database."""
        try:
            self._rows = self._service.list_findings(detections_only=False) if self._service.db_path.exists() else []
        except Exception:
            log.exception("Could not load detections")
            self._rows = []
            self.banner.set_notice("Could not read findings from the database.", kind="danger")
        open_rows = [r for r in self._rows if r["status"] != "dismissed"]
        counts = Counter(r["severity"] for r in open_rows)
        for index, level in enumerate(_LEVELS, 1):
            self.severity_combo.setItemText(index, f"{level.capitalize()} ({counts[level]})")

        techniques: dict[str, list[dict]] = {}
        for row in open_rows:
            data = row["observed_data"]
            if data.get("mitre_technique"):
                techniques.setdefault(data["mitre_technique"], []).append(row)
        ordered = sorted(techniques.items(), key=lambda item: -len(item[1]))
        self.techniques_table.setRowCount(len(ordered))
        for r, (technique, rows) in enumerate(ordered):
            name = next((n for x in rows if (n := x["observed_data"].get("mitre_name"))), "")
            highest = min((x["severity"] for x in rows), key=lambda s: _LEVELS.index(s) if s in _LEVELS else 99)
            self.techniques_table.setItem(r, 0, QTableWidgetItem(technique))
            self.techniques_table.setItem(r, 1, QTableWidgetItem(name))
            self.techniques_table.setItem(r, 2, QTableWidgetItem(str(len(rows))))
            self.techniques_table.setItem(r, 3, severity_item(highest))
        self.demo_btn.setText("Remove demo evidence" if self._has_demo() else "Load demo evidence")
        self._apply_filter()

    def _apply_filter(self) -> None:
        selected = self.current_finding()
        terms = parse(self.search.text(), FINDING_FIELDS)
        severity, status = self.severity_combo.currentData(), self.status_combo.currentData()

        def matches(row: dict) -> bool:
            if severity and row["severity"] != severity:
                return False
            if status == "open" and row["status"] == "dismissed":
                return False
            if status not in ("", "open") and row["status"] != status:
                return False
            if not terms:
                return True
            seen = row["observed_data"]
            haystack = f"{row['title']} {row['source_file']} {row['explanation']} {row['note']} {json.dumps(seen, ensure_ascii=False, default=str)}"
            fields = {
                "severity": row["severity"], "status": row["status"], "note": row["note"], "rule": row["detection_rule"],
                "file": Path(row["source_file"] or "").name, "technique": seen.get("mitre_technique"), "user": seen.get("username"),
                "host": seen.get("hostname"), "ip": f"{seen.get('source_ip') or ''} {seen.get('destination_ip') or ''}",
            }
            return query.matches(terms, haystack.lower(), fields, row["timestamp"])

        self._visible = [r for r in self._rows if matches(r)]
        self.table.blockSignals(True)
        self.table.clearSelection()
        self.table.setCurrentItem(None)
        self.table.setRowCount(len(self._visible))
        for r, row in enumerate(self._visible):
            data = row["observed_data"]
            self.table.setItem(r, 0, severity_item(row["severity"]))
            values = (
                row["title"], data.get("mitre_technique"), data.get("source_ip"),
                (row["timestamp"] or "")[:19].replace("T", " "), Path(row["source_file"] or "").name, row["status"],
            )
            for c, value in enumerate(values, start=1):
                item = QTableWidgetItem(str(value or ""))
                item.setToolTip(str(value or ""))
                self.table.setItem(r, c, item)
        self.table.blockSignals(False)
        if selected:
            for r, row in enumerate(self._visible):
                if row["finding_id"] == selected["finding_id"]:
                    self.table.selectRow(r)
                    break
        self.count_label.setText(f"{len(self._visible)} of {len(self._rows)} findings shown")
        self._show_detail()

    def _show_technique(self, row: int, _column: int) -> None:
        self.tabs.setCurrentIndex(0)
        self.search.setText(self.techniques_table.item(row, 0).text())

    def _add_finding(self) -> None:
        dialog = FindingDialog(self)
        if dialog.exec():
            self.add_finding(dialog.finding())

    def add_finding(self, finding: Finding) -> None:
        """Store a finding that the user wrote."""
        with get_connection(self._service.db_path) as conn:
            save_finding(conn, finding, datetime.now(timezone.utc).isoformat())
        self.refresh()
        self.show_finding_id(finding.finding_id)
        self.data_changed.emit()

    def current_finding(self) -> Optional[dict]:
        """Return the selected finding, if any."""
        rows = {index.row() for index in self.table.selectedIndexes()}
        row = next(iter(rows), -1)
        return self._visible[row] if 0 <= row < len(self._visible) else None

    def show_finding_id(self, finding_id: str) -> bool:
        """Select a finding by its permanent ID."""
        return any(r["finding_id"] == finding_id and self.select_finding(r["id"]) for r in self._rows)

    def select_finding(self, row_id: int) -> bool:
        """Select a finding by its database ID, clearing filters that hide it."""
        if not any(r["id"] == row_id for r in self._rows):
            return False
        self.tabs.setCurrentIndex(0)
        self.search.clear()
        self.severity_combo.setCurrentIndex(0)
        self.status_combo.setCurrentIndex(self.status_combo.findData(""))
        for r, row in enumerate(self._visible):
            if row["id"] == row_id:
                self.table.selectRow(r)
                self.table.scrollToItem(self.table.item(r, 0))
                self._show_detail()
                return True
        return False

    def _show_detail(self) -> None:
        finding = self.current_finding()
        for button in self.action_buttons:
            button.setEnabled(finding is not None)
        if finding is None:
            self.detail.clear()
            return
        data = {k: v for k, v in finding["observed_data"].items() if v not in (None, "", [], {})}
        technique = f"{data.pop('mitre_technique', '')} {data.pop('mitre_name', '')}".strip()
        lines = [finding["title"], "", finding["explanation"] or "", ""]
        if finding["note"]:
            lines += [f"Your note: {finding['note']}", ""]
        lines += [
            f"What it may mean: {finding['interpretation'] or '-'}",
            "",
            "What to do next (check each command before you run it):",
            advice_text(finding),
            "",
            f"ATT&CK technique:  {technique or '-'}",
            f"Severity:          {finding['severity']} (confidence: {finding['confidence']})",
            f"Rule:              {finding['detection_rule'] or '-'}",
            f"Evidence:          {finding['source_file'] or '-'} {finding['record_reference'] or ''}",
            "",
        ]
        hidden = decoded_parts(json.dumps(data, ensure_ascii=False, default=str))
        if hidden:
            lines += ["Hidden in Base64:", *hidden, ""]
        lines += ["Observed:", json.dumps(data, indent=2, ensure_ascii=False, default=str)]
        self.detail.setPlainText("\n".join(lines))

    # ------------------------------------------------------------------ #
    # Actions
    # ------------------------------------------------------------------ #
    def _set_status(self, status: str) -> None:
        finding = self.current_finding()
        if finding:
            self._service.set_status(finding["finding_id"], status)
            self.refresh()
            self.data_changed.emit()

    def _edit_note(self) -> None:
        finding = self.current_finding()
        if finding:
            text, accepted = QInputDialog.getMultiLineText(self, "Note", finding["title"], finding["note"])
            if accepted:
                self.set_note(finding["finding_id"], text)

    def set_note(self, finding_id: str, text: str) -> None:
        self._service.set_note(finding_id, text)
        self.refresh()
        self.data_changed.emit()

    def _copy_steps(self) -> None:
        finding = self.current_finding()
        if finding:
            QGuiApplication.clipboard().setText(advice_text(finding))
            self.banner.set_notice("The next steps are on the clipboard. Check each command before you run it.", kind="ok")

    def _show_events(self) -> None:
        finding = self.current_finding()
        if not finding:
            return
        seen, words = finding["observed_data"], []
        if seen.get("source_ip"):
            words.append(f"ip:{seen['source_ip']}")
        elif seen.get("username"):
            words.append(f'user:"{seen["username"]}"')
        words += around(finding["timestamp"], minutes=30)
        self.events_requested.emit(" ".join(words))

    def _show_missed(self) -> None:
        QMessageBox.information(self, "What SENTINEL can miss", "\n\n".join(f"{title}: {text}" for title, text in MISSED))

    def _request_lookup(self) -> None:
        finding = self.current_finding()
        if not finding:
            return
        data = finding["observed_data"]
        for value in (data.get("source_ip"), data.get("destination_ip"), data.get("domain")):
            if value and (normalize_ip(value) is None or not is_private_ip(value)):
                self.lookup_requested.emit(str(value))
                return
        self.banner.set_notice("This finding has no public address or domain to look up.", kind="warn")

    def _request_explanation(self) -> None:
        finding = self.current_finding()
        if not finding:
            return
        data = finding["observed_data"]
        facts = "\n".join(f"{k}: {v}" for k, v in data.items() if v not in (None, "", [], {}))
        self.explain_requested.emit(
            "Explain this security finding in plain language. Say how likely it is to be a false alarm, "
            "what to check next, and how to respond.\n\n"
            f"{finding['title']}\n{finding['explanation']}\n{facts}",
            finding["finding_id"],
        )

    def _export_dialog(self) -> None:
        path, _ = QFileDialog.getSaveFileName(self, "Export findings", "sentinel-detections.csv", "CSV files (*.csv)")
        if not path:
            return
        try:
            self.export_csv(Path(path))
            self.banner.set_notice(f"Exported {len(self._visible)} findings to {path}.", kind="ok")
        except OSError as exc:
            self.banner.set_notice(f"The export failed. {explain_error(exc)}", kind="danger")

    def _export_layer_dialog(self) -> None:
        path, _ = QFileDialog.getSaveFileName(self, "Export layer", "sentinel-attack-layer.json", "JSON files (*.json)")
        if not path:
            return
        try:
            self.export_layer(Path(path))
            self.banner.set_notice(f"Saved to {path}. Open it at mitre-attack.github.io/attack-navigator with Open Existing Layer.", kind="ok")
        except OSError as exc:
            self.banner.set_notice(f"The export failed. {explain_error(exc)}", kind="danger")

    def export_layer(self, path: Path) -> None:
        """Write the techniques found as a layer for MITRE's ATT&CK Navigator."""
        with get_connection(self._service.db_path) as conn:
            path.write_text(json.dumps(navigator_layer(load_findings(conn, limit=100_000)), indent=2), encoding="utf-8")

    def export_csv(self, path: Path) -> None:
        """Write the findings currently shown to ``path``."""
        with path.open("w", newline="", encoding="utf-8-sig") as f:
            writer = csv.writer(f)
            writer.writerow([*_EXPORT_FIELDS, "mitre_technique", "source_ip"])
            for row in self._visible:
                data = row["observed_data"]
                writer.writerow(
                    [_csv_safe(row[k]) for k in _EXPORT_FIELDS]
                    + [_csv_safe(data.get("mitre_technique")), _csv_safe(data.get("source_ip"))]
                )

    # ------------------------------------------------------------------ #
    # Background work
    # ------------------------------------------------------------------ #
    @property
    def demo_dir(self) -> Path:
        return self._service.db_path.parent / "demo-evidence"

    @property
    def any_reviewed(self) -> bool:
        return any(r["status"] != "new" for r in self._rows)

    def _has_demo(self) -> bool:
        prefix = str(self.demo_dir)
        return any((r["source_file"] or "").startswith(prefix) for r in self._rows)

    @property
    def current_task(self) -> str:
        """Describe the background work in progress, if any."""
        return "scanning evidence" if self._job_id else ""

    def _start(self, work, notice: str) -> Optional[str]:
        if self._job_id is None:
            self._set_busy(True)
            self.banner.set_notice(notice, kind="info")
            self._job_id = self._job_manager.submit(work)
        return self._job_id

    def _set_busy(self, busy: bool) -> None:
        self.scan_btn.setEnabled(not busy)
        self.demo_btn.setEnabled(not busy)
        self.import_rules_btn.setEnabled(not busy)
        self.download_rules_btn.setEnabled(not busy)

    def scan(self) -> Optional[str]:
        """Run every rule over all stored evidence."""
        service = self._service

        def _work(cancel=None):
            return f"Scan finished: {len(service.scan_all(cancel=cancel))} findings."

        return self._start(_work, "Scanning all evidence…")

    def load_demo(self) -> None:
        """Import synthetic evidence, or remove it if it is already loaded."""
        service, folder = self._service, self.demo_dir
        if self._has_demo():
            def _remove():
                return f"Demo evidence removed ({service.remove_evidence_under(folder)} files)."

            self._start(_remove, "Removing demo evidence…")
            return

        def _work():
            logs, capture = write_demo_evidence(folder)
            importer = LogImporter(build_default_registry(), service.db_path)
            with_hashes = service.known_hashes()
            for path in logs:
                if sha256_file(path) not in with_hashes:
                    importer.import_file(path)
            service.scan_logs()
            return capture

        self._start(_work, "Creating and scanning demo evidence…")

    def _on_job_completed(self, job_id: str, result) -> None:
        if job_id != self._job_id:
            return
        self._job_id = None
        self._set_busy(False)
        if isinstance(result, Path):
            self.banner.set_notice(
                "Demo evidence loaded: a staged attack with made-up addresses. Remove it with the button above.", kind="ok"
            )
            self.capture_requested.emit(result)
        elif isinstance(result, ImportResult):
            self._rules_edited(f"{result.summary()} Press Scan all evidence to use them.")
            return
        else:
            self.banner.set_notice(str(result), kind="ok")
        self.refresh()
        self.evidence_changed.emit()

    def _on_job_failed(self, job_id: str, error: str) -> None:
        if job_id == self._job_id:
            self._job_id = None
            self._set_busy(False)
            self.banner.set_notice(f"That did not work: {error}", kind="danger")

    def _on_job_cancelled(self, job_id: str) -> None:
        if job_id == self._job_id:
            self._job_id = None
            self._set_busy(False)
            self.banner.set_notice("Scan cancelled.", kind="warn")
