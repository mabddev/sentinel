"""Main application window for SENTINEL.

A native desktop shell with a navigation sidebar, stacked module workspace,
and status bar.  No browser engine is used; everything is standard PySide6
widgets styled by :mod:`sentinel.gui.theme`.
"""

from __future__ import annotations

import sqlite3
from pathlib import Path
from typing import Optional

from PySide6.QtCore import Qt, QTimer
from PySide6.QtGui import QKeySequence, QShortcut
from PySide6.QtWidgets import (
    QApplication,
    QFileDialog,
    QFrame,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QListWidget,
    QListWidgetItem,
    QMainWindow,
    QMessageBox,
    QStackedWidget,
    QStatusBar,
    QSystemTrayIcon,
    QVBoxLayout,
    QWidget,
)

from sentinel import __version__
from sentinel.core.config import AppSettings
from sentinel.core.database import default_db_path, get_connection, init_database
from sentinel.core.errors import explain_error
from sentinel.core.job_manager import JobManager
from sentinel.core.logging import get_logger
from sentinel.gui.ai_panel import AIAssistantPanel
from sentinel.gui.ai_workspace import AIWorkspace
from sentinel.gui.config_builder_panel import ConfigBuilderPanel
from sentinel.gui.dashboard import Dashboard
from sentinel.gui.detections_panel import DetectionsPanel
from sentinel.gui.investigations_panel import InvestigationsPanel
from sentinel.gui.logs.log_viewer import LogViewer
from sentinel.gui.monitor_panel import MonitorPanel
from sentinel.gui.network_panel import NetworkPanel
from sentinel.gui.plain_dialog import PlainWordsDialog
from sentinel.gui.search_widgets import SearchPage
from sentinel.gui.settings import SettingsPanel
from sentinel.gui.theme import apply_theme
from sentinel.gui.threat_intel_panel import ThreatIntelPanel
from sentinel.gui.ui_state import UiState, pack, unpack
from sentinel.modules.detection import DetectionService
from sentinel.modules.correlation.report_data import load_findings
from sentinel.modules.correlation.story import build_stories
from sentinel.modules.host.check import CheckResult, check_computer, remember_clean, scan_folder
from sentinel.modules.plain import explain_check, search_from_reply, search_prompt, summary_prompt
from sentinel.modules.network.pcap_parser import PcapParser

log = get_logger(__name__)

# Navigation entries: (display name, object key used to identify the page)
NAV_ITEMS = [
    ("Dashboard", "dashboard"),
    ("Detections", "detections"),
    ("Investigations", "investigations"),
    ("Live Monitor", "monitor"),
    ("Log Analyzer", "logs"),
    ("Network Forensics", "network"),
    ("Threat Intelligence", "intelligence"),
    ("Configuration Builder", "config"),
    ("AI Assistant", "ai"),
    ("Settings", "settings"),
]


def _is_capture(path: Path) -> bool:
    """Tell a packet capture from a log by its first bytes."""
    try:
        with path.open("rb") as f:
            return PcapParser().detect(path, f.read(16)) > 0
    except OSError:
        return False


class Sidebar(QFrame):
    """Left-hand navigation."""

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setFrameShape(QFrame.StyledPanel)
        self.setFixedWidth(220)
        self.setObjectName("sidebar")

        layout = QVBoxLayout(self)
        layout.setContentsMargins(10, 18, 10, 14)
        layout.setSpacing(4)

        brand = QLabel("SENTINEL")
        brand.setObjectName("brandTitle")
        brand.setAlignment(Qt.AlignHCenter)
        layout.addWidget(brand)

        meta = QLabel(f"v{__version__}")
        meta.setObjectName("brandMeta")
        meta.setAlignment(Qt.AlignHCenter)
        layout.addWidget(meta)
        layout.addSpacing(14)

        self.list = QListWidget()
        self.list.setFocusPolicy(Qt.NoFocus)
        self.list.setUniformItemSizes(True)
        for label, key in NAV_ITEMS:
            item = QListWidgetItem(label)
            item.setData(Qt.UserRole, key)
            self.list.addItem(item)
        self.list.setCurrentRow(0)
        layout.addWidget(self.list, stretch=1)

    def current_key(self) -> str:
        item = self.list.currentItem()
        if item is None:
            return "dashboard"
        return item.data(Qt.UserRole)

    def set_current_key(self, key: str) -> None:
        for i in range(self.list.count()):
            item = self.list.item(i)
            if item.data(Qt.UserRole) == key:
                if self.list.currentRow() == i:
                    self.list.currentRowChanged.emit(i)  # come back from the search results
                self.list.setCurrentRow(i)
                return


class MainWindow(QMainWindow):
    """Top-level application window hosting all SENTINEL modules."""

    def __init__(self, config, job_manager: Optional[JobManager] = None, parent=None):
        super().__init__(parent)
        self._config = config
        self._tray: Optional[QSystemTrayIcon] = None
        self._last_alert = ""
        self._check_job: Optional[str] = None
        self._last_check: Optional[CheckResult] = None
        self._last_result: Optional[CheckResult] = None  # also of a folder
        self._to_open: list[Path] = []
        self._opened_many = False
        self.job_manager = job_manager or JobManager(
            max_concurrent=config.settings.max_concurrent_jobs if config else 4,
            parent=self,
        )
        self.setWindowTitle("SENTINEL")
        self.resize(1140, 740)
        self.setMinimumSize(860, 560)
        self._setup_ui()
        apply_theme(config.settings.theme if config else "system")

    def _effective_db_path(self) -> Path:
        configured_db = self._config.settings.database_path if self._config else ""
        return Path(configured_db) if configured_db else default_db_path()

    def _setup_ui(self) -> None:
        central = QWidget()
        self.setCentralWidget(central)
        root = QHBoxLayout(central)
        root.setContentsMargins(0, 0, 0, 0)
        root.setSpacing(0)

        self.sidebar = Sidebar()
        root.addWidget(self.sidebar)

        content = QVBoxLayout()
        content.setContentsMargins(0, 0, 0, 0)
        content.setSpacing(0)
        root.addLayout(content, stretch=1)
        self.find_box = QLineEdit()
        self.find_box.setPlaceholderText("Search everything: an address, a user, a file, a domain (Ctrl+K)")
        self.find_box.setClearButtonEnabled(True)
        self.find_box.setFocusPolicy(Qt.ClickFocus)  # so it does not take the first key press
        self.find_box.textChanged.connect(self._find)
        find_row = QHBoxLayout()
        find_row.setContentsMargins(20, 10, 20, 0)
        find_row.addWidget(self.find_box)
        content.addLayout(find_row)
        self.stack = QStackedWidget()
        content.addWidget(self.stack, stretch=1)

        db_path = self._effective_db_path()
        self._ui = self._config.settings.ui_state if self._config else {}
        self._pages: dict[str, QWidget] = {}
        self.last_page = "dashboard"  # what the user looked at before the assistant

        settings = self._config.settings if self._config else AppSettings()
        self.detection = DetectionService(
            db_path, sensitivity=settings.detection_sensitivity, automatic=settings.auto_detect
        )

        # Real implemented panels for every navigation item
        self.dashboard = Dashboard(db_path, ui=self._ui)
        self.detections_panel = DetectionsPanel(self.detection, job_manager=self.job_manager)
        self.investigations_panel = InvestigationsPanel(db_path, job_manager=self.job_manager)
        self.log_viewer = LogViewer(db_path, job_manager=self.job_manager, detection=self.detection)
        self.network_panel = NetworkPanel(db_path, job_manager=self.job_manager, detection=self.detection)
        self.threat_intel_panel = ThreatIntelPanel(db_path, job_manager=self.job_manager, detection=self.detection)
        self.monitor_panel = MonitorPanel(self.detection, job_manager=self.job_manager)
        self.config_builder_panel = ConfigBuilderPanel()
        self.ai_panel = AIAssistantPanel(
            job_manager=self.job_manager, config=self._config, workspace=AIWorkspace(self)
        )
        self.settings_panel = SettingsPanel(self._config)

        self._add_page("dashboard", self.dashboard)
        self._add_page("detections", self.detections_panel)
        self._add_page("investigations", self.investigations_panel)
        self._add_page("monitor", self.monitor_panel)
        self._add_page("logs", self.log_viewer)
        self._add_page("network", self.network_panel)
        self._add_page("intelligence", self.threat_intel_panel)
        self._add_page("config", self.config_builder_panel)
        self._add_page("ai", self.ai_panel)
        self._add_page("settings", self.settings_panel)

        self.search_page = SearchPage(db_path, self.job_manager)
        self.search_page.chosen.connect(self._open_result)
        self.stack.addWidget(self.search_page)
        self.find_box.returnPressed.connect(lambda: self.search_page.open_row(max(0, self.search_page.table.currentRow())))
        for searches in (self.detections_panel.saved_searches, self.log_viewer.saved_searches):
            searches.use_store(self._ui)
            searches.ai_requested.connect(self._ask_for_search)

        # Wire cross-panel updates (on-demand, zero polling)
        self.dashboard.navigate_requested.connect(self.sidebar.set_current_key)
        self.dashboard.open_requested.connect(self.choose_files)
        self.dashboard.demo_requested.connect(self._load_demo)
        self.dashboard.watch_requested.connect(self._watch_computer)
        self.dashboard.check_requested.connect(self.check_computer)
        self.dashboard.folder_requested.connect(self._choose_folder)
        self.dashboard.cancel_requested.connect(lambda: self.job_manager.cancel(self._check_job or ""))
        self.dashboard.clean_requested.connect(self._remember_clean)
        self.job_manager.job_completed.connect(self._check_done)
        self.job_manager.job_failed.connect(lambda job, error: self._check_stopped(job, f"The check did not work: {error}"))
        self.job_manager.job_cancelled.connect(lambda job: self._check_stopped(job, "The check was cancelled."))
        self.dashboard.address_chosen.connect(self.show_address)
        self.dashboard.finding_requested.connect(self.show_finding)
        for panel in (self.log_viewer, self.network_panel):
            panel.finished.connect(self._open_next)
            panel.findings_requested.connect(lambda: self.show_page("detections"))
        self.dashboard.guide_requested.connect(self._follow_guide)
        self.investigations_panel.report_exported.connect(lambda: self.dashboard.guide_done("report"))
        self.detections_panel.events_requested.connect(self.show_events)
        for keys, action in (
            (QKeySequence.Open, self.choose_files), ("Ctrl+K", self._focus_find), (QKeySequence.Find, self._focus_filter),
            (QKeySequence.Refresh, self.refresh_page), ("F1", self.show_shortcuts),
        ):
            QShortcut(QKeySequence(keys), self, activated=action)
        for number, (_label, key) in enumerate(NAV_ITEMS, 1):
            QShortcut(QKeySequence(f"Ctrl+{number % 10}"), self, activated=lambda k=key: self.show_page(k))
        QShortcut(QKeySequence("Esc"), self.search_page, activated=self._leave_search, context=Qt.WidgetWithChildrenShortcut)
        QShortcut(QKeySequence("Esc"), self.find_box, activated=self._leave_search, context=Qt.WidgetShortcut)
        self.setAcceptDrops(True)
        self.log_viewer.data_changed.connect(self._on_data_changed)
        self.network_panel.data_changed.connect(self._on_data_changed)
        self.threat_intel_panel.data_changed.connect(self._on_data_changed)
        self.detections_panel.data_changed.connect(self._on_findings_reviewed)
        self.detections_panel.evidence_changed.connect(self._on_evidence_changed)
        self.detections_panel.capture_requested.connect(self.network_panel.parse_capture)
        self.detections_panel.lookup_requested.connect(lambda value: self.open_lookup(value, run=True))
        self.monitor_panel.data_changed.connect(self._on_data_changed)
        self.threat_intel_panel.rules_downloaded.connect(self._on_rules_downloaded)
        self.monitor_panel.alerts_raised.connect(self._notify)
        self.monitor_panel.finding_requested.connect(self.show_finding)
        self.investigations_panel.finding_requested.connect(self.show_finding)
        self.detections_panel.explain_requested.connect(self.explain)
        self.investigations_panel.explain_requested.connect(self.explain)
        self.dashboard.summary_requested.connect(self._explain_check)
        self.settings_panel.settings_changed.connect(self._on_settings_changed)

        # Status bar
        status_bar = QStatusBar()
        self.setStatusBar(status_bar)
        self.status_label = QLabel(f"Ready · DB: {db_path.name}")
        status_bar.addWidget(self.status_label, stretch=1)

        # Wire navigation
        self.sidebar.list.currentRowChanged.connect(self._on_nav_changed)
        self.sidebar.list.itemClicked.connect(lambda item: self._on_nav_changed(self.sidebar.list.row(item)))
        self._on_nav_changed(0)
        self._state = UiState(self._ui, self._pages)
        self._state.restore()
        self.restoreGeometry(unpack(self._ui.get("window")))
        if self._ui.get("page") in self._pages:
            self.show_page(self._ui["page"])

    def _add_page(self, key: str, widget: QWidget) -> None:
        self._pages[key] = widget
        self.stack.addWidget(widget)

    def pages(self) -> dict[str, str]:
        """Return page keys and their names."""
        return {key: label for label, key in NAV_ITEMS}

    def page(self, key: str) -> QWidget:
        return self._pages[key]

    def show_page(self, key: str) -> None:
        self.sidebar.set_current_key(key)

    def _on_data_changed(self) -> None:
        self.detections_panel.refresh()
        self._on_findings_reviewed()

    def _on_findings_reviewed(self) -> None:
        if self.detections_panel.any_reviewed:
            self.dashboard.guide_done("review")
        self.dashboard.refresh()
        self.investigations_panel.refresh()

    def _on_evidence_changed(self) -> None:
        self.log_viewer.refresh(show_errors=False)
        self.network_panel.refresh()
        self._on_findings_reviewed()

    def open_lookup(self, indicator: str, *, run: bool = False) -> None:
        """Fill in an online lookup, and start it if the user asked for it."""
        self.threat_intel_panel.prepare_lookup(indicator)
        self.sidebar.set_current_key("intelligence")
        if run:
            self.threat_intel_panel.look_up()

    # ------------------------------------------------------------------ #
    # Opening files from anywhere
    # ------------------------------------------------------------------ #
    def choose_files(self) -> None:
        paths, _ = QFileDialog.getOpenFileNames(
            self, "Open logs or packet captures", "",
            "All files (*);;Logs and captures (*.log *.txt *.json *.jsonl *.csv *.evtx *.xml *.gz *.xz *.bz2 *.journal *.pcap *.pcapng *.cap)",
        )
        self.open_files([Path(p) for p in paths])

    def open_files(self, paths: list[Path]) -> None:
        """Open logs and captures one after another, each on the right page."""
        self._to_open += [p for p in paths if p.is_file()]
        self._opened_many = len(self._to_open) > 1
        self._open_next()

    def _open_next(self) -> None:
        if self.log_viewer.current_task or self.network_panel.current_task:
            return
        if not self._to_open:
            if self._opened_many:
                self._opened_many = False
                self.show_page("detections")
            return
        path = self._to_open.pop(0)
        self.status_label.setText(f"Opening {path.name}…" + (f" {len(self._to_open)} more to go" if self._to_open else ""))
        if _is_capture(path):
            self.show_page("network")
            self.network_panel.parse_capture(path)
        else:
            self.show_page("logs")
            self.log_viewer.import_file(path)

    def dragEnterEvent(self, event) -> None:
        if event.mimeData().hasUrls():
            event.acceptProposedAction()

    def dropEvent(self, event) -> None:
        self.open_files([Path(url.toLocalFile()) for url in event.mimeData().urls() if url.isLocalFile()])

    # ------------------------------------------------------------------ #
    # Search, shortcuts, and what is remembered
    # ------------------------------------------------------------------ #
    def _find(self, text: str) -> None:
        if text.strip():
            self.stack.setCurrentWidget(self.search_page)
            self.search_page.search(text)
        elif self.stack.currentWidget() is self.search_page:
            self._leave_search()

    def _leave_search(self) -> None:
        self.show_page(self.sidebar.current_key())

    def _open_result(self, result: dict) -> None:
        kind, target = result["kind"], result["target"]
        self._leave_search()
        if kind == "Finding":
            self.show_finding(target)
        elif kind == "Event":
            self.show_events(target)
        elif kind == "Log file":
            self.show_page("logs")
            self.log_viewer.show_file(target)
        elif kind == "Capture":
            self.show_page("network")
            self.network_panel.tabs.setCurrentWidget(self.network_panel.saved_table)
        else:
            self.show_page("network")
            self.network_panel.show_saved(result["capture"], target, names=kind == "DNS name")

    def show_events(self, text: str) -> None:
        """Show the log events that match a search."""
        self.show_page("logs")
        self.log_viewer.show_events(text)

    def _focus_find(self) -> None:
        self.find_box.setFocus()
        self.find_box.selectAll()

    def _focus_filter(self) -> None:
        page = self.stack.currentWidget()
        box = getattr(page, "search", None)
        if isinstance(box, QLineEdit):
            page.tabs.setCurrentIndex(0)
            box.setFocus()
            box.selectAll()
        else:
            self._focus_find()

    def refresh_page(self) -> None:
        refresh = getattr(self.stack.currentWidget(), "refresh", None)
        if callable(refresh):
            refresh()

    def show_shortcuts(self) -> None:
        pages = "".join(f"<tr><td>Ctrl+{n % 10}</td><td>{label}</td></tr>" for n, (label, _key) in enumerate(NAV_ITEMS, 1))
        QMessageBox.information(self, "Keyboard shortcuts", (
            "<table cellpadding=3><tr><td>Ctrl+K</td><td>Search everything</td></tr><tr><td>Ctrl+F</td><td>Filter this page</td></tr>"
            "<tr><td>Ctrl+O</td><td>Open files</td></tr><tr><td>F5</td><td>Refresh this page</td></tr><tr><td>Esc</td><td>Leave the search</td></tr>"
            f"{pages}</table>"
        ))

    def _follow_guide(self, step: str) -> None:
        self.show_page("detections" if step == "review" else "investigations")
        if step == "report":
            self.investigations_panel.export_btn.showMenu()

    def closeEvent(self, event) -> None:
        self.job_manager.cancel_all()
        if self._config:
            self._state.save()
            self._ui["window"], self._ui["page"] = pack(self.saveGeometry()), self.last_page
            try:
                self._config.save()
            except OSError:
                log.warning("Could not remember the window state")
        super().closeEvent(event)

    def _load_demo(self) -> None:
        self.show_page("detections")
        self.detections_panel.load_demo()

    # ------------------------------------------------------------------ #
    # Check of this computer
    # ------------------------------------------------------------------ #
    @property
    def _checks(self) -> Path:
        return self.detection.db_path.parent / "checks"

    @property
    def _look_up(self) -> bool:
        return self._config is None or self._config.settings.look_up_hashes

    def _start_check(self, work, notice: str) -> None:
        if self._check_job is None:
            self.show_page("dashboard")
            self.dashboard.show_check(notice, busy=True)
            self._check_job = self.job_manager.submit(work)

    def check_computer(self) -> None:
        """Look for signs of an attack on this computer, in the background."""
        self._start_check(lambda cancel=None: check_computer(self.detection, self._checks, online=self._look_up, cancel=cancel),
                          "Checking programs, settings, downloads, and logs. You can keep working…")

    def _choose_folder(self) -> None:
        folder = QFileDialog.getExistingDirectory(self, "Check a folder for malware")
        if folder:
            self.check_folder(Path(folder))

    def check_folder(self, folder: Path) -> None:
        """Check the files of one folder for malware, in the background."""
        self._start_check(lambda cancel=None: scan_folder(self.detection, self._checks, folder, online=self._look_up, cancel=cancel), f"Checking the files in {folder}…")

    def _check_done(self, job: str, result: object) -> None:
        if job != self._check_job or not isinstance(result, CheckResult):
            return
        self._check_job = None
        self._last_result = result
        whole = bool(result.files) or not (result.snapshot and result.snapshot.name == "malware scan.json") and result.snapshot is not None
        if whole:
            self._last_check = result
            text = result.summary() + (" Compared with the clean state you remembered." if result.compared else "")
        else:
            text = f"{len(result.findings)} suspicious file(s) among {result.items:,} checked." if result.findings else f"No malware found in {result.items:,} file(s)."
        self.dashboard.show_check("\n".join([text, *result.notes]), found=bool(result.findings), can_remember=whole)
        self._on_evidence_changed()
        self.detections_panel.refresh()

    def _check_stopped(self, job: str, text: str) -> None:
        if job == self._check_job:
            self._check_job = None
            self.dashboard.show_check(text)
            self._on_evidence_changed()
            self.detections_panel.refresh()

    def _remember_clean(self) -> None:
        check = self._last_check
        if check is None or check.snapshot is None or not check.snapshot.is_file():
            return
        question = "Later checks will report everything that has changed since this one. Do you trust this computer as it is now?"
        if check.serious:
            question = f"This check has {check.serious} serious finding(s). Review them first, or an attack may count as normal.\n\n{question}"
        if QMessageBox.question(self, "Remember as clean", question) == QMessageBox.Yes:
            remember_clean(self._checks, check.snapshot)
            self.dashboard.show_check("Remembered. The next check reports what has changed since this one.", found=bool(check.findings))

    def _watch_computer(self) -> None:
        self.show_page("monitor")
        self.monitor_panel.watch_computer()

    def show_address(self, address: str) -> None:
        """List the findings about one address."""
        self.detections_panel.tabs.setCurrentIndex(0)
        self.detections_panel.search.setText(address)
        self.show_page("detections")

    def show_finding(self, finding_id: str) -> None:
        """Open a finding on the Detections page."""
        if self.detections_panel.show_finding_id(finding_id):
            self.sidebar.set_current_key("detections")

    def start_online_updates(self) -> None:
        """Keep the Tor and threat lists fresh while the app is open."""
        self._update_timer = QTimer(self)
        self._update_timer.timeout.connect(self._update_lists)
        self._update_timer.start(60 * 60 * 1000)
        QTimer.singleShot(1500, self._update_lists)  # let the window appear first

    def _update_lists(self) -> None:
        if self._config and self._config.settings.auto_update_lists:
            self.threat_intel_panel.update_lists(only_old=True, with_rules=not self._config.settings.community_rules)

    def _on_rules_downloaded(self) -> None:
        if self._config:
            self._config.settings.community_rules = True  # removed rules must not come back by themselves
            self._config.save()
        self.detections_panel.refresh_rules()

    def _notify(self, findings: list) -> None:
        """Show a desktop notification for new alerts."""
        QApplication.alert(self)
        if not QSystemTrayIcon.isSystemTrayAvailable():
            return
        if self._tray is None:
            self._tray = QSystemTrayIcon(QApplication.windowIcon(), self)
            self._tray.setToolTip("SENTINEL")
            self._tray.activated.connect(lambda _reason: self._open_alert())
            self._tray.messageClicked.connect(self._open_alert)
            self._tray.show()
        self._last_alert = findings[0].finding_id
        more = f"\nand {len(findings) - 1} more" if len(findings) > 1 else ""
        self._tray.showMessage(f"{findings[0].severity.capitalize()} alert", f"{findings[0].title}{more}", QSystemTrayIcon.Warning)

    def _open_alert(self) -> None:
        self.showNormal() if self.isMinimized() else self.show()
        self.raise_()
        self.activateWindow()
        self.show_finding(self._last_alert)

    def explain(self, title: str, text: str, prompt: str) -> None:
        """Show a text in plain words, which an AI model can write again."""
        dialog = PlainWordsDialog(self.ai_panel, title, text, prompt, parent=self)
        dialog.setup_requested.connect(self._set_up_ai)
        dialog.open()

    def _ask_for_search(self, box: QLineEdit, question: str, fields: tuple) -> None:
        """Let an AI model turn a question into a search for one of the filter boxes."""
        dialog = PlainWordsDialog(self.ai_panel, "Write a search with AI", question, search_prompt(question, fields),
                                  answer=lambda reply: search_from_reply(reply, fields), parent=self)
        dialog.setup_requested.connect(self._set_up_ai)
        dialog.used.connect(box.setText)
        dialog.open()

    def _set_up_ai(self) -> None:
        self.ai_panel.show_setup()
        self.sidebar.set_current_key("ai")

    def _explain_check(self) -> None:
        """Sum up the last check of this computer, or of a folder."""
        check = self._last_result
        if check is None:
            return
        found = check.findings
        with get_connection(self.detection.db_path) as conn:
            ids = {f.get("finding_id") for f in found}
            now = {f.finding_id: f for f in load_findings(conn, limit=5000) if f.finding_id in ids}
        stories = build_stories(now.values())
        text = explain_check([now[f["finding_id"]].to_dict() if f.get("finding_id") in now else f for f in found], stories, check.checked() if check.events else f"Checked {check.items:,} file(s).")
        self.explain("The check in plain words", text, summary_prompt(text, "a check of one computer"))

    def _on_settings_changed(self) -> None:
        apply_theme(self._config.settings.theme)
        db_path = self._effective_db_path()
        try:
            init_database(db_path)  # creates a new one, or adds what an older version did not have
        except (sqlite3.Error, OSError) as exc:
            log.exception("The database could not be opened")
            QMessageBox.warning(self, "Database", f"This database cannot be used, so the current one stays open.\n\n{explain_error(exc)}")
            return
        self.detection.db_path = db_path
        self.detection.sensitivity = self._config.settings.detection_sensitivity
        self.detection.automatic = self._config.settings.auto_detect
        self.detections_panel.refresh_rules()
        self.detections_panel.refresh()
        self.dashboard.set_db_path(db_path)
        self.log_viewer.set_db_path(db_path)
        self.network_panel.set_db_path(db_path)
        self.threat_intel_panel.set_db_path(db_path)
        self.investigations_panel.set_db_path(db_path)
        self.search_page.set_db_path(db_path)
        self.status_label.setText(f"Settings applied · DB: {db_path.name}")

    def _on_nav_changed(self, row: int) -> None:
        item = self.sidebar.list.item(row)
        if item is None:
            return
        key = item.data(Qt.UserRole)
        if key != "ai":
            self.last_page = key
        if key == "investigations" and self.investigations_panel.has_story:
            self.dashboard.guide_done("story")
        widget = self._pages.get(key)
        if widget is not None:
            self.stack.setCurrentWidget(widget)
            self.find_box.clear()
        self.status_label.setText(f"{item.text()} · DB: {self._effective_db_path().name}")
        log.debug("Navigated to %s", key)
