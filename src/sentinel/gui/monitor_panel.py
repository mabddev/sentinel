"""Live Monitor page: watch logs and get told when an attack appears."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Optional

from PySide6.QtCore import QTimer, Signal
from PySide6.QtWidgets import (
    QComboBox,
    QFileDialog,
    QHBoxLayout,
    QLabel,
    QMenu,
    QPushButton,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from sentinel.core.job_manager import JobManager
from sentinel.core.logging import get_logger
from sentinel.gui.widgets import NoticeBanner, PageHeader, make_table, severity_item
from sentinel.models.finding import Finding
from sentinel.modules.detection import DetectionService
from sentinel.modules.detection.monitor import WINDOWS_LOGS, PollResult, Watch, available_sources, default_sources, open_source

log = get_logger(__name__)

POLL_MS = 4000
MAX_ALERT_ROWS = 500
_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}


@dataclass
class _Row:
    """One line of the list of watched logs."""

    target: str
    name: str
    state: str = "Opening…"
    watch: Optional[Watch] = None
    job_id: Optional[str] = None
    alerts: int = 0
    last: str = ""


def _start_folder() -> str:
    return "/var/log" if Path("/var/log").is_dir() else ""


class MonitorPanel(QWidget):
    """Lists watched logs and the alerts they raise."""

    data_changed = Signal()
    alerts_raised = Signal(list)  # findings serious enough to notify about
    finding_requested = Signal(str)  # finding ID

    def __init__(self, service: DetectionService, job_manager: Optional[JobManager] = None, parent=None):
        super().__init__(parent)
        self._service = service
        self._job_manager = job_manager or JobManager(max_concurrent=2, parent=self)
        self._rows: list[_Row] = []
        self._alerts: list[Finding] = []
        self._timer = QTimer(self)
        self._timer.setInterval(POLL_MS)
        self._timer.timeout.connect(self.poll)
        self._job_manager.job_completed.connect(self._on_completed)
        self._job_manager.job_failed.connect(self._on_failed)
        self._setup_ui()

    def _setup_ui(self) -> None:
        root = QVBoxLayout(self)
        root.setContentsMargins(20, 18, 20, 16)
        root.setSpacing(10)
        header = PageHeader("Live Monitor", "Watch logs as they are written and get an alert when an attack appears.")
        self.add_btn = QPushButton("Watch a log")
        menu = QMenu(self.add_btn)
        menu.addAction("Log file…", self._choose_file)
        menu.addSeparator()
        for target, label in available_sources().items():
            menu.addAction(label, lambda t=target: self.watch(t))
        self.add_btn.setMenu(menu)
        self.start_btn = QPushButton("Watch this computer")
        self.start_btn.setObjectName("primaryButton")
        self.start_btn.setToolTip("Watches the main security logs of this computer.")
        self.start_btn.clicked.connect(self.watch_computer)
        header.add_action(self.add_btn)
        header.add_action(self.start_btn)
        root.addWidget(header)

        self.banner = NoticeBanner(
            "Nothing is being watched. Press Watch this computer, or choose a single log. Watching stops when you close SENTINEL."
        )
        root.addWidget(self.banner)

        self.sources_table = make_table(["Log", "State", "New events", "Alerts", "Last event"], stretch=1)
        self.sources_table.setMaximumHeight(220)
        self.sources_table.itemSelectionChanged.connect(self._update_buttons)
        root.addWidget(self.sources_table)
        bar = QHBoxLayout()
        bar.addWidget(QLabel("Notify me about:"))
        self.level_box = QComboBox()
        for label, level in (("Medium and worse", "medium"), ("High and worse", "high"), ("Critical only", "critical"), ("Nothing", "")):
            self.level_box.addItem(label, level)
        self.level_box.setCurrentIndex(1)
        bar.addWidget(self.level_box)
        bar.addStretch(1)
        self.stop_btn = QPushButton("Stop selected")
        self.stop_btn.clicked.connect(self._stop_selected)
        self.stop_all_btn = QPushButton("Stop all")
        self.stop_all_btn.clicked.connect(self.stop_all)
        bar.addWidget(self.stop_btn)
        bar.addWidget(self.stop_all_btn)
        root.addLayout(bar)

        root.addWidget(QLabel("Alerts (double-click one for details)"))
        self.alerts_table = make_table(["Time", "Severity", "Alert", "Log"], stretch=2)
        self.alerts_table.cellDoubleClicked.connect(lambda row, _c: self.finding_requested.emit(self._alerts[row].finding_id))
        root.addWidget(self.alerts_table, stretch=1)
        self._update_buttons()

    # ------------------------------------------------------------------ #
    # Choosing what to watch
    # ------------------------------------------------------------------ #
    def _choose_file(self) -> None:
        path, _ = QFileDialog.getOpenFileName(self, "Choose a log file to watch", _start_folder(), "All files (*);;Log files (*.log *.txt *.json *.jsonl)")
        if path:
            self.watch(path)

    def watch_computer(self) -> None:
        """Watch the usual security logs of this computer."""
        targets = default_sources()
        if not targets:
            self.banner.set_notice("No readable system log was found. Choose a log file, or start SENTINEL with more rights.", kind="warn")
        for target in targets:
            self.watch(target)

    def watch(self, target: str) -> None:
        """Start watching a file or a Windows log."""
        target = str(target)
        self._rows = [r for r in self._rows if r.target != target or r.watch or r.job_id]  # allow another try after an error
        if any(r.target == target for r in self._rows):
            return
        service = self._service
        row = _Row(target, WINDOWS_LOGS.get(target) or Path(target).name)
        self._rows.append(row)
        row.job_id = self._job_manager.submit(lambda: Watch(open_source(target), service))
        self._timer.start()
        self._show()

    def _stop_selected(self) -> None:
        row = self.sources_table.currentRow()
        if 0 <= row < len(self._rows):
            del self._rows[row]  # a check still running is ignored when it ends
            self._after_stop()

    def stop_all(self) -> None:
        self._rows.clear()
        self._after_stop()

    def _after_stop(self) -> None:
        if not self._rows:
            self._timer.stop()
        self._show()

    @property
    def current_task(self) -> str:
        """Describe what is being watched, if anything."""
        names = [r.name for r in self._rows if r.watch]
        return f"watching {', '.join(names)}" if names else ""

    # ------------------------------------------------------------------ #
    # Checking
    # ------------------------------------------------------------------ #
    def poll(self) -> None:
        """Ask every watched log for new events."""
        for row in self._rows:
            if row.watch and row.job_id is None:
                row.job_id = self._job_manager.submit(row.watch.poll)

    def _row_for(self, job_id: str) -> Optional[_Row]:
        return next((r for r in self._rows if r.job_id == job_id), None)

    def _on_completed(self, job_id: str, result) -> None:
        row = self._row_for(job_id)
        if row is None:
            return
        row.job_id = None
        if isinstance(result, Watch):
            row.watch, row.state = result, "Watching"
        elif isinstance(result, PollResult):
            row.state = "Watching"
            if not result.events:
                return
            row.last = f"{datetime.now():%H:%M:%S}"
            row.alerts += len(result.alerts)
            if result.alerts:
                self._add_alerts(result.alerts)
        self._show()

    def _on_failed(self, job_id: str, error: str) -> None:
        row = self._row_for(job_id)
        if row is not None:
            row.job_id = None
            row.state = error
            self._show()

    def _add_alerts(self, findings: list[Finding]) -> None:
        self._alerts = (sorted(findings, key=lambda f: -_RANK.get(f.severity, 0)) + self._alerts)[:MAX_ALERT_ROWS]
        self.alerts_table.setRowCount(len(self._alerts))
        for r, finding in enumerate(self._alerts):
            seen = (finding.timestamp or "")[:19].replace("T", " ")
            self.alerts_table.setItem(r, 0, QTableWidgetItem(seen))
            self.alerts_table.setItem(r, 1, severity_item(finding.severity))
            self.alerts_table.setItem(r, 2, QTableWidgetItem(finding.title))
            self.alerts_table.setItem(r, 3, QTableWidgetItem(finding.source_file or ""))
        self.data_changed.emit()
        level = self.level_box.currentData()
        serious = [f for f in findings if level and _RANK.get(f.severity, 0) >= _RANK[level]]
        if serious:
            self.alerts_raised.emit(serious)

    def _show(self) -> None:
        self.sources_table.setRowCount(len(self._rows))
        for r, row in enumerate(self._rows):
            count = str(row.watch.event_count) if row.watch else ""
            for c, text in enumerate((row.name, row.state, count, str(row.alerts), row.last)):
                item = QTableWidgetItem(text)
                item.setToolTip(text)
                self.sources_table.setItem(r, c, item)
        watching = [r for r in self._rows if r.watch]
        failed = [r for r in self._rows if not r.watch and not r.job_id]
        if watching:
            note = f" {len(failed)} could not be opened; the State column says why." if failed else ""
            self.banner.set_notice(f"Watching {len(watching)} log(s). Leave SENTINEL open to keep watching.{note}", kind="warn" if failed else "ok")
        elif failed:
            self.banner.set_notice(failed[0].state, kind="danger")
        elif not self._rows:
            self.banner.set_notice("Nothing is being watched. Press Watch this computer, or choose a single log.", kind="info")
        self._update_buttons()

    def _update_buttons(self) -> None:
        self.stop_btn.setEnabled(bool(self.sources_table.selectedItems()))
        self.stop_all_btn.setEnabled(bool(self._rows))
