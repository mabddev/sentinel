"""Investigations panel for SENTINEL.

Unifies attack stories, rule-based correlation (:class:`CorrelationEngine`),
chronological timeline construction (:class:`InvestigationTimeline`), and
report export (:class:`ReportExporter`).
"""

from __future__ import annotations

from pathlib import Path

from PySide6.QtCore import Qt, Signal
from PySide6.QtWidgets import (
    QComboBox,
    QFileDialog,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QMenu,
    QPushButton,
    QScrollArea,
    QTableWidget,
    QTableWidgetItem,
    QTabWidget,
    QVBoxLayout,
    QWidget,
)

from sentinel.core.database import get_connection
from sentinel.core.logging import get_logger
from sentinel.gui.story_view import StoryView
from sentinel.gui.widgets import NoticeBanner, PageHeader, severity_item
from sentinel.models.event import NormalizedEvent
from sentinel.models.finding import Finding
from sentinel.modules.correlation.engine import CorrelationEngine
from sentinel.modules.correlation.report_data import load_findings, report_data
from sentinel.modules.correlation.reports import ReportExporter
from sentinel.modules.correlation.story import Story, build_stories
from sentinel.modules.correlation.timeline import InvestigationTimeline

log = get_logger(__name__)


class InvestigationsPanel(QWidget):
    """Attack stories, related findings, timeline, and report export."""

    finding_requested = Signal(str)  # finding ID

    def __init__(self, db_path: Path, parent=None):
        super().__init__(parent)
        self._db_path = Path(db_path)
        self._engine = CorrelationEngine()
        self._findings: list[Finding] = []
        self._events: list[NormalizedEvent] = []
        self._stories: list[Story] = []
        self._setup_ui()
        self.refresh()

    def _setup_ui(self) -> None:
        root = QVBoxLayout(self)
        root.setContentsMargins(20, 18, 20, 16)
        root.setSpacing(10)

        header = PageHeader(
            "Investigations",
            "Follow an attack from start to finish, see what belongs together, and export a report.",
        )
        self.export_btn = QPushButton("Export report")
        menu = QMenu(self.export_btn)
        for label, kind in (("Web page (HTML)…", "html"), ("PDF…", "pdf"), ("Data (JSON)…", "json")):
            menu.addAction(label, lambda k=kind: self._export_dialog(k))
        self.export_btn.setMenu(menu)
        header.add_action(self.export_btn)
        root.addWidget(header)

        self.banner = NoticeBanner("Click a step to see its evidence.", kind="info")
        root.addWidget(self.banner)

        self.tabs = QTabWidget()

        # --- Attack story tab ---------------------------------------- #
        story_tab = QWidget()
        story_layout = QVBoxLayout(story_tab)
        story_layout.setContentsMargins(8, 8, 8, 8)
        chooser = QHBoxLayout()
        self.story_box = QComboBox()
        self.story_box.currentIndexChanged.connect(self._show_story)
        chooser.addWidget(QLabel("Attack:"))
        chooser.addWidget(self.story_box, stretch=1)
        story_layout.addLayout(chooser)
        self.story_summary = QLabel("")
        self.story_summary.setObjectName("storySummary")
        self.story_summary.setWordWrap(True)
        self.story_summary.setTextInteractionFlags(Qt.TextSelectableByMouse)
        story_layout.addWidget(self.story_summary)
        self.story_view = StoryView()
        self.story_view.step_chosen.connect(self.finding_requested)
        area = QScrollArea()
        area.setWidgetResizable(True)
        area.setWidget(self.story_view)
        story_layout.addWidget(area, stretch=1)
        self.tabs.addTab(story_tab, "Attack story")

        # --- Correlations tab ---------------------------------------- #
        self.clusters_table = self._make_table(["Severity", "What they share", "Findings", "First seen", "Last seen", "Titles"])
        self.tabs.addTab(self.clusters_table, "Related findings")

        # --- Timeline tab -------------------------------------------- #
        tl_tab = QWidget()
        tl_layout = QVBoxLayout(tl_tab)
        tl_layout.setContentsMargins(8, 8, 8, 8)
        tl_bar = QHBoxLayout()
        self.tl_type_combo = QComboBox()
        for label, kind in (("Events and findings", "all"), ("Events", "event"), ("Findings", "finding")):
            self.tl_type_combo.addItem(label, kind)
        self.tl_type_combo.currentIndexChanged.connect(self._rebuild_timeline)
        tl_bar.addWidget(QLabel("Show:"))
        tl_bar.addWidget(self.tl_type_combo)
        tl_bar.addStretch(1)
        tl_layout.addLayout(tl_bar)

        self.timeline_table = self._make_table(["Timestamp", "Type", "Severity", "Source", "Title", "Description"])
        tl_layout.addWidget(self.timeline_table, stretch=1)
        self.tabs.addTab(tl_tab, "Timeline")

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
        self.refresh()

    def refresh(self) -> None:
        self._findings = []
        self._events = []
        if not self._db_path.exists():
            return
        try:
            with get_connection(self._db_path) as conn:
                self._findings = load_findings(conn)
                e_rows = conn.execute(
                    "SELECT timestamp, platform, source, event_type, event_id, severity, message, parser_name, line_number FROM events ORDER BY timestamp DESC LIMIT 1000"
                ).fetchall()
                for r in e_rows:
                    self._events.append(
                        NormalizedEvent(
                            timestamp=r["timestamp"],
                            platform=r["platform"],
                            source=r["source"],
                            event_type=r["event_type"],
                            event_id=r["event_id"],
                            severity=r["severity"],
                            message=r["message"],
                            parser_name=r["parser_name"],
                            line_number=r["line_number"],
                        )
                    )
        except Exception:
            log.debug("Could not refresh investigations data", exc_info=True)

        self._rebuild_timeline()
        self.run_correlation()
        self._refresh_stories()

    def run_correlation(self) -> int:
        """Group findings that share an address, user, or computer."""
        clusters = self._engine.correlate(self._findings)
        titles = {f.finding_id: f.title for f in self._findings}
        self.clusters_table.setRowCount(len(clusters))
        for i, c in enumerate(clusters):
            names = "; ".join(titles.get(f, f) for f in c.finding_ids[:20])
            vals = [c.severity, c.title, str(len(c.finding_ids)), c.first_seen or "", c.last_seen or "", names]
            for col, v in enumerate(vals):
                self.clusters_table.setItem(i, col, severity_item(v) if col == 0 else QTableWidgetItem(v))
        return len(clusters)

    def _refresh_stories(self) -> None:
        chosen = self.story_box.currentText()
        self._stories = build_stories(self._findings)
        self.story_box.blockSignals(True)
        self.story_box.clear()
        self.story_box.addItems([s.title for s in self._stories])
        self.story_box.setCurrentIndex(max(0, self.story_box.findText(chosen)) if self._stories else -1)
        self.story_box.setEnabled(bool(self._stories))
        self.story_box.blockSignals(False)
        self._show_story()

    def _show_story(self) -> None:
        index = self.story_box.currentIndex()
        story = self._stories[index] if 0 <= index < len(self._stories) else None
        self.story_summary.setText(story.summary if story else "")
        self.story_view.set_story(story)

    def _rebuild_timeline(self) -> None:
        tl = InvestigationTimeline()
        for e in self._events:
            tl.add_event(e)
        for f in self._findings:
            tl.add_finding(f)
        kind = self.tl_type_combo.currentData()
        entries = tl.build() if kind == "all" else tl.filter_by_type(kind)
        self.timeline_table.setRowCount(len(entries))
        for i, entry in enumerate(entries):
            vals = [entry.timestamp, entry.type, entry.severity or "", entry.source, entry.title, entry.description]
            for c, v in enumerate(vals):
                self.timeline_table.setItem(i, c, QTableWidgetItem(v))

    def _export_dialog(self, kind: str) -> None:
        path, _ = QFileDialog.getSaveFileName(
            self, "Export report", f"sentinel-investigation.{kind}", f"{kind.upper()} (*.{kind});;All files (*)"
        )
        if path:
            self.export_report(Path(path), kind)

    def export_report(self, target: Path, kind: str) -> Path:
        """Write findings, attack stories, and related findings to a file."""
        exporter = ReportExporter(output_dir=target.parent)
        export = {"json": exporter.export_json, "html": exporter.export_html, "pdf": exporter.export_pdf}[kind]
        path = Path(export(report_data(self._findings), target.stem))
        note = " No PDF engine was found, so it is a web page you can print." if kind == "pdf" and path.suffix != ".pdf" else ""
        self.banner.set_notice(f"Report saved to {path}.{note}", kind="ok")
        return path
