"""Main application window for SENTINEL.

A native desktop shell with a navigation sidebar, stacked module workspace,
and status bar.  No browser engine is used; everything is standard PySide6
widgets styled by :mod:`sentinel.gui.theme`.
"""

from __future__ import annotations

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
    QListWidget,
    QListWidgetItem,
    QMainWindow,
    QStackedWidget,
    QStatusBar,
    QSystemTrayIcon,
    QVBoxLayout,
    QWidget,
)

from sentinel import __version__
from sentinel.core.config import AppSettings
from sentinel.core.database import default_db_path
from sentinel.core.job_manager import JobManager
from sentinel.core.logging import get_logger
from sentinel.gui.ai_panel import AIAssistantPanel
from sentinel.gui.ai_workspace import AIWorkspace
from sentinel.gui.config_builder_panel import ConfigBuilderPanel
from sentinel.gui.dashboard import Dashboard
from sentinel.gui.detections_panel import DetectionsPanel
from sentinel.gui.hash_panel import HashPanel
from sentinel.gui.investigations_panel import InvestigationsPanel
from sentinel.gui.logs.log_viewer import LogViewer
from sentinel.gui.monitor_panel import MonitorPanel
from sentinel.gui.network_panel import NetworkPanel
from sentinel.gui.settings import SettingsPanel
from sentinel.gui.theme import apply_theme
from sentinel.gui.threat_intel_panel import ThreatIntelPanel
from sentinel.gui.tool_center_panel import ToolCenterPanel
from sentinel.modules.adapters.registry import configure_custom_paths, scan_tools, set_cached_registry
from sentinel.modules.detection import DetectionService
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
    ("Hash Intelligence", "hashes"),
    ("Threat Intelligence", "intelligence"),
    ("Configuration Builder", "config"),
    ("Tool Center", "tools"),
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
                self.list.setCurrentRow(i)
                return


class MainWindow(QMainWindow):
    """Top-level application window hosting all SENTINEL modules."""

    def __init__(self, config, job_manager: Optional[JobManager] = None, parent=None):
        super().__init__(parent)
        self._config = config
        self._tray: Optional[QSystemTrayIcon] = None
        self._last_alert = ""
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

        self.stack = QStackedWidget()
        root.addWidget(self.stack, stretch=1)

        db_path = self._effective_db_path()
        self._pages: dict[str, QWidget] = {}
        self.last_page = "dashboard"  # what the user looked at before the assistant

        settings = self._config.settings if self._config else AppSettings()
        configure_custom_paths(settings.tool_options)
        if settings.custom_tools or any(o.get("path") for o in settings.tool_options.values()):
            set_cached_registry(scan_tools(settings.custom_tools))
        self.detection = DetectionService(
            db_path, sensitivity=settings.detection_sensitivity, automatic=settings.auto_detect
        )

        # Real implemented panels for every navigation item
        self.dashboard = Dashboard(db_path)
        self.detections_panel = DetectionsPanel(self.detection, job_manager=self.job_manager)
        self.investigations_panel = InvestigationsPanel(db_path)
        self.log_viewer = LogViewer(db_path, job_manager=self.job_manager, detection=self.detection)
        self.network_panel = NetworkPanel(db_path, job_manager=self.job_manager, detection=self.detection)
        self.hash_panel = HashPanel(job_manager=self.job_manager)
        self.threat_intel_panel = ThreatIntelPanel(db_path, job_manager=self.job_manager, detection=self.detection)
        self.monitor_panel = MonitorPanel(self.detection, job_manager=self.job_manager)
        self.config_builder_panel = ConfigBuilderPanel()
        self.tool_center_panel = ToolCenterPanel(job_manager=self.job_manager, config=self._config, db_path=db_path)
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
        self._add_page("hashes", self.hash_panel)
        self._add_page("intelligence", self.threat_intel_panel)
        self._add_page("config", self.config_builder_panel)
        self._add_page("tools", self.tool_center_panel)
        self._add_page("ai", self.ai_panel)
        self._add_page("settings", self.settings_panel)

        # Wire cross-panel updates (on-demand, zero polling)
        self.dashboard.navigate_requested.connect(self.sidebar.set_current_key)
        self.dashboard.open_requested.connect(self.choose_files)
        self.dashboard.demo_requested.connect(self._load_demo)
        self.dashboard.watch_requested.connect(self._watch_computer)
        self.dashboard.address_chosen.connect(self.show_address)
        self.dashboard.finding_requested.connect(self.show_finding)
        for panel in (self.log_viewer, self.network_panel):
            panel.finished.connect(self._open_next)
            panel.findings_requested.connect(lambda: self.show_page("detections"))
        QShortcut(QKeySequence.Open, self, activated=self.choose_files)
        self.setAcceptDrops(True)
        self.log_viewer.data_changed.connect(self._on_data_changed)
        self.network_panel.data_changed.connect(self._on_data_changed)
        self.threat_intel_panel.data_changed.connect(self._on_data_changed)
        self.tool_center_panel.data_changed.connect(self._on_data_changed)
        self.detections_panel.data_changed.connect(self._on_findings_reviewed)
        self.detections_panel.evidence_changed.connect(self._on_evidence_changed)
        self.detections_panel.capture_requested.connect(self.network_panel.parse_capture)
        self.detections_panel.lookup_requested.connect(lambda value: self.open_lookup(value, run=True))
        self.monitor_panel.data_changed.connect(self._on_data_changed)
        self.threat_intel_panel.rules_downloaded.connect(self._on_rules_downloaded)
        self.monitor_panel.alerts_raised.connect(self._notify)
        self.monitor_panel.finding_requested.connect(self.show_finding)
        self.investigations_panel.finding_requested.connect(self.show_finding)
        self.detections_panel.explain_requested.connect(self._open_explanation)
        self.settings_panel.settings_changed.connect(self._on_settings_changed)

        # Status bar
        status_bar = QStatusBar()
        self.setStatusBar(status_bar)
        self.status_label = QLabel(f"Ready · DB: {db_path.name}")
        status_bar.addWidget(self.status_label, stretch=1)

        # Wire navigation
        self.sidebar.list.currentRowChanged.connect(self._on_nav_changed)
        self._on_nav_changed(0)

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
            "Logs and captures (*.log *.txt *.json *.jsonl *.csv *.evtx *.xml *.gz *.pcap *.pcapng *.cap);;All files (*)",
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

    def _load_demo(self) -> None:
        self.show_page("detections")
        self.detections_panel.load_demo()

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
            self.threat_intel_panel.update_lists(only_old=True, with_rules=not self._config.settings.sigma_downloaded)

    def _on_rules_downloaded(self) -> None:
        if self._config:
            self._config.settings.sigma_downloaded = True  # removed rules must not come back by themselves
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

    def _open_explanation(self, prompt: str, reference: str) -> None:
        self.ai_panel.prepare_prompt(prompt, reference)
        self.sidebar.set_current_key("ai")

    def _on_settings_changed(self) -> None:
        apply_theme(self._config.settings.theme)
        db_path = self._effective_db_path()
        self.detection.db_path = db_path
        self.detection.sensitivity = self._config.settings.detection_sensitivity
        self.detection.automatic = self._config.settings.auto_detect
        self.detections_panel.refresh_rules()
        self.detections_panel.refresh()
        self.tool_center_panel.set_db_path(db_path)
        self.dashboard.set_db_path(db_path)
        self.log_viewer.set_db_path(db_path)
        self.network_panel.set_db_path(db_path)
        self.threat_intel_panel.set_db_path(db_path)
        self.investigations_panel.set_db_path(db_path)
        self.status_label.setText(f"Settings applied · DB: {db_path.name}")

    def _on_nav_changed(self, row: int) -> None:
        item = self.sidebar.list.item(row)
        if item is None:
            return
        key = item.data(Qt.UserRole)
        if key != "ai":
            self.last_page = key
        widget = self._pages.get(key)
        if widget is not None:
            self.stack.setCurrentWidget(widget)
        self.status_label.setText(f"{item.text()} · DB: {self._effective_db_path().name}")
        log.debug("Navigated to %s", key)
