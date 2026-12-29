"""Detections workspace: review suspicious activity found in logs and captures."""

from __future__ import annotations

import csv
import json
from collections import Counter
from pathlib import Path
from typing import Optional

from PySide6.QtCore import Qt, Signal
from PySide6.QtWidgets import (
    QComboBox,
    QFileDialog,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QMessageBox,
    QPlainTextEdit,
    QPushButton,
    QSplitter,
    QTableWidgetItem,
    QTabWidget,
    QVBoxLayout,
    QWidget,
)

from sentinel.core.job_manager import JobManager
from sentinel.core.logging import get_logger
from sentinel.core.parser_registry import sha256_file
from sentinel.gui.theme import make_mono_font
from sentinel.gui.widgets import MetricTile, NoticeBanner, PageHeader, make_table, severity_item
from sentinel.modules.detection import RULES, DetectionService
from sentinel.modules.detection.demo import write_demo_evidence
from sentinel.modules.detection.service import STATUSES
from sentinel.modules.logs.importer import LogImporter
from sentinel.modules.logs.preset import build_default_registry
from sentinel.modules.network.extraction import is_private_ip, normalize_ip

log = get_logger(__name__)

_LEVELS = ("critical", "high", "medium", "low", "info")
_COLUMNS = ("Severity", "Finding", "ATT&CK", "Source IP", "Time (UTC)", "File", "Status")
_EXPORT_FIELDS = (
    "severity", "confidence", "title", "explanation", "interpretation", "timestamp",
    "source_file", "record_reference", "detection_rule", "status",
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
    lookup_requested = Signal(str)  # indicator to look up on VirusTotal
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
        self._setup_ui()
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
        header.add_action(self.demo_btn)
        header.add_action(self.scan_btn)
        root.addWidget(header)

        self.banner = NoticeBanner(
            "Import a log or open a capture and it is scanned automatically. Findings are leads to check, not proof.",
            kind="info",
        )
        root.addWidget(self.banner)

        tiles = QHBoxLayout()
        tiles.setSpacing(10)
        self.tiles = {level: MetricTile(level.capitalize(), "0") for level in _LEVELS[:4]}
        for tile in self.tiles.values():
            tiles.addWidget(tile)
        root.addLayout(tiles)

        self.tabs = QTabWidget()
        self.tabs.addTab(self._build_findings_tab(), "Findings")
        self.techniques_table = make_table(["Technique", "Name", "Findings", "Highest severity"], stretch=1)
        self.tabs.addTab(self.techniques_table, "ATT&&CK techniques")
        self.rules_table = make_table(["Rule", "Name", "Looks in", "ATT&CK", "What a match may mean"], stretch=4)
        self.rules_table.setRowCount(len(RULES))
        for r, rule in enumerate(RULES.values()):
            sources = "logs, network" if rule.source == "both" else rule.source
            for c, text in enumerate((rule.rule_id, rule.name, sources, rule.technique, rule.meaning)):
                item = QTableWidgetItem(text)
                item.setToolTip(text)
                self.rules_table.setItem(r, c, item)
        self.tabs.addTab(self.rules_table, f"Rules ({len(RULES)})")
        root.addWidget(self.tabs, stretch=1)

    def _build_findings_tab(self) -> QWidget:
        tab = QWidget()
        layout = QVBoxLayout(tab)
        layout.setContentsMargins(8, 8, 8, 8)
        layout.setSpacing(8)

        bar = QHBoxLayout()
        self.search = QLineEdit()
        self.search.setPlaceholderText("Filter by address, title, technique, or file…")
        self.search.setClearButtonEnabled(True)
        self.search.textChanged.connect(self._apply_filter)
        self.severity_combo = QComboBox()
        self.severity_combo.addItem("All severities", "")
        for level in _LEVELS:
            self.severity_combo.addItem(level.capitalize(), level)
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
        splitter.setStretchFactor(0, 3)
        splitter.setStretchFactor(1, 2)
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
            ("VirusTotal", self._request_lookup, "Prepare a lookup of the source address. Nothing is sent yet."),
            ("Explain with AI", self._request_explanation, "Prepare a prompt. Nothing is sent yet."),
        ):
            button = QPushButton(label)
            button.setToolTip(tip)
            button.clicked.connect(lambda _checked=False, h=handler: h())
            self.action_buttons.append(button)
            actions.addWidget(button)
        self.export_btn = QPushButton("Export CSV…")
        self.export_btn.clicked.connect(self._export_dialog)
        actions.addWidget(self.export_btn)
        layout.addLayout(actions)
        return tab

    # ------------------------------------------------------------------ #
    # Data
    # ------------------------------------------------------------------ #
    def refresh(self) -> None:
        """Reload findings from the database."""
        try:
            self._rows = self._service.list_findings() if self._service.db_path.exists() else []
        except Exception:
            log.exception("Could not load detections")
            self._rows = []
            self.banner.set_notice("Could not read findings from the database.", kind="danger")
        open_rows = [r for r in self._rows if r["status"] != "dismissed"]
        counts = Counter(r["severity"] for r in open_rows)
        for level, tile in self.tiles.items():
            tile.set_value(counts[level])

        techniques: dict[tuple, list[dict]] = {}
        for row in open_rows:
            data = row["observed_data"]
            if data.get("mitre_technique"):
                techniques.setdefault((data["mitre_technique"], data.get("mitre_name", "")), []).append(row)
        ordered = sorted(techniques.items(), key=lambda item: -len(item[1]))
        self.techniques_table.setRowCount(len(ordered))
        for r, ((technique, name), rows) in enumerate(ordered):
            highest = min((x["severity"] for x in rows), key=lambda s: _LEVELS.index(s) if s in _LEVELS else 99)
            self.techniques_table.setItem(r, 0, QTableWidgetItem(technique))
            self.techniques_table.setItem(r, 1, QTableWidgetItem(name))
            self.techniques_table.setItem(r, 2, QTableWidgetItem(str(len(rows))))
            self.techniques_table.setItem(r, 3, severity_item(highest))
        self.demo_btn.setText("Remove demo evidence" if self._has_demo() else "Load demo evidence")
        self._apply_filter()

    def _apply_filter(self) -> None:
        selected = self.current_finding()
        text = self.search.text().strip().lower()
        severity, status = self.severity_combo.currentData(), self.status_combo.currentData()

        def matches(row: dict) -> bool:
            if severity and row["severity"] != severity:
                return False
            if status == "open" and row["status"] == "dismissed":
                return False
            if status not in ("", "open") and row["status"] != status:
                return False
            haystack = f"{row['title']} {row['source_file']} {row['explanation']} {json.dumps(row['observed_data'])}"
            return not text or text in haystack.lower()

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

    def current_finding(self) -> Optional[dict]:
        """Return the selected finding, if any."""
        rows = {index.row() for index in self.table.selectedIndexes()}
        row = next(iter(rows), -1)
        return self._visible[row] if 0 <= row < len(self._visible) else None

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
        lines = [
            finding["title"],
            "",
            finding["explanation"] or "",
            "",
            f"What it may mean: {finding['interpretation'] or '-'}",
            f"ATT&CK technique:  {technique or '-'}",
            f"Severity:          {finding['severity']} (confidence: {finding['confidence']})",
            f"Rule:              {finding['detection_rule']}",
            f"Evidence:          {finding['source_file'] or '-'} {finding['record_reference'] or ''}",
            "",
            "Observed:",
            json.dumps(data, indent=2, default=str),
        ]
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
            self.banner.set_notice(f"Export failed: {exc}", kind="danger")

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
        else:
            self.banner.set_notice(str(result), kind="ok")
        self.refresh()
        self.evidence_changed.emit()

    def _on_job_failed(self, job_id: str, error: str) -> None:
        if job_id == self._job_id:
            self._job_id = None
            self._set_busy(False)
            self.banner.set_notice(f"Scan failed: {error}", kind="danger")

    def _on_job_cancelled(self, job_id: str) -> None:
        if job_id == self._job_id:
            self._job_id = None
            self._set_busy(False)
            self.banner.set_notice("Scan cancelled.", kind="warn")
