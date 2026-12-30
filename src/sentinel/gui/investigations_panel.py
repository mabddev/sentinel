"""Investigations panel for SENTINEL.

Unifies attack stories, rule-based correlation (:class:`CorrelationEngine`),
chronological timeline construction (:class:`InvestigationTimeline`), and
report export (:class:`ReportExporter`).
"""

from __future__ import annotations

from pathlib import Path
from typing import Optional

from PySide6.QtCore import Qt, Signal
from PySide6.QtGui import QColor
from PySide6.QtWidgets import (
    QComboBox,
    QFileDialog,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QMenu,
    QPushButton,
    QScrollArea,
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
from sentinel.core.query import matches, parse
from sentinel.gui.search_widgets import search_help
from sentinel.gui.story_view import StoryView
from sentinel.gui.widgets import SEVERITY_COLORS, NoticeBanner, PageHeader, make_table, severity_item
from sentinel.models.event import NormalizedEvent
from sentinel.models.finding import Finding
from sentinel.modules import evidence
from sentinel.modules.correlation.engine import CorrelationEngine
from sentinel.modules.correlation.report_data import load_findings, report_data
from sentinel.modules.correlation.reports import ReportExporter
from sentinel.modules.correlation.story import Story, build_stories
from sentinel.modules.correlation.timeline import InvestigationTimeline
from sentinel.modules.plain import explain_story, summary_prompt

log = get_logger(__name__)


class InvestigationsPanel(QWidget):
    """Attack stories, related findings, timeline, and report export."""

    finding_requested = Signal(str)  # finding ID
    explain_requested = Signal(str, str, str)  # title, text, text for an AI model
    report_exported = Signal()

    REMEMBERED = ("tl_type_combo",)

    def __init__(self, db_path: Path, parent=None, *, job_manager: Optional[JobManager] = None):
        super().__init__(parent)
        self._db_path = Path(db_path)
        self._engine = CorrelationEngine()
        self._findings: list[Finding] = []
        self._events: list[NormalizedEvent] = []
        self._stories: list[Story] = []
        self._job_manager = job_manager or JobManager(max_concurrent=1, parent=self)
        self._verify_job: Optional[str] = None
        self._job_manager.job_completed.connect(self._on_verified)
        self._job_manager.job_failed.connect(self._on_verify_failed)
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
        self.explain_btn = QPushButton("In plain words")
        self.explain_btn.setToolTip("Retells the attack step by step and says what to do first.")
        self.explain_btn.clicked.connect(self._explain_story)
        chooser.addWidget(self.explain_btn)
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
        self.tl_search = QLineEdit()
        self.tl_search.setPlaceholderText("Filter, for example: root after:2026-01-15 -cron")
        self.tl_search.setToolTip(search_help(("severity", "source", "type")))
        self.tl_search.setClearButtonEnabled(True)
        self.tl_search.textChanged.connect(self._rebuild_timeline)
        tl_bar.addWidget(self.tl_search, stretch=1)
        tl_layout.addLayout(tl_bar)

        self.timeline_table = self._make_table(["Timestamp", "Type", "Severity", "Source", "Title", "Description"])
        tl_layout.addWidget(self.timeline_table, stretch=1)
        self.tabs.addTab(tl_tab, "Timeline")

        # --- Evidence tab -------------------------------------------- #
        evidence_tab = QWidget()
        evidence_layout = QVBoxLayout(evidence_tab)
        evidence_layout.setContentsMargins(8, 8, 8, 8)
        bar = QHBoxLayout()
        self.verify_btn = QPushButton("Verify evidence")
        self.verify_btn.setToolTip("Reads every file again and compares its SHA-256 with the one from when it was opened.")
        self.verify_btn.clicked.connect(self.verify_evidence)
        self.verify_label = QLabel("")
        self.verify_label.setObjectName("pageSubtitle")
        self.verify_label.setWordWrap(True)
        bar.addWidget(self.verify_btn)
        bar.addWidget(self.verify_label, stretch=1)
        evidence_layout.addLayout(bar)
        self.evidence_table = make_table(["File", "State", "Opened (UTC)", "SHA-256"], stretch=0)
        self.activity_table = make_table(["Time (UTC)", "What was done", "Details"], stretch=2)
        halves = QSplitter(Qt.Orientation.Vertical)
        halves.addWidget(self.evidence_table)
        halves.addWidget(self.activity_table)
        evidence_layout.addWidget(halves, stretch=1)
        self.tabs.addTab(evidence_tab, "Evidence and activity")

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

        self._show_evidence()
        self._rebuild_timeline()
        self.run_correlation()
        self._refresh_stories()

    def _show_evidence(self, checked: Optional[list[dict]] = None) -> None:
        try:
            with get_connection(self._db_path) as conn:
                files, entries, broken = checked or evidence.evidence_files(conn), evidence.activity(conn), evidence.broken_entry(conn)
        except Exception:
            log.debug("Could not read the activity record", exc_info=True)
            return
        self.evidence_table.setRowCount(len(files))
        for r, file in enumerate(files):
            state = file.get("state") or (evidence.LIVE if file["file_hash"].startswith("live:") else "Not checked yet")
            values = (Path(file["file_path"]).name, state, str(file["opened"])[:19].replace("T", " "), file["file_hash"])
            for c, value in enumerate(values):
                item = QTableWidgetItem(value)
                item.setToolTip(file["file_path"] if c == 0 else value)
                if c == 1 and state not in (evidence.UNCHANGED, evidence.LIVE, "Not checked yet"):
                    item.setForeground(QColor(SEVERITY_COLORS["critical"]))
                self.evidence_table.setItem(r, c, item)
        self.verify_btn.setEnabled(bool(files))
        self.activity_table.setRowCount(len(entries))
        for r, entry in enumerate(entries):
            for c, value in enumerate((entry["at"][:19].replace("T", " "), entry["action"], entry["detail"])):
                item = QTableWidgetItem(value)
                item.setToolTip(value)
                self.activity_table.setItem(r, c, item)
        self.verify_label.setText(
            f"Entry {broken} of the activity record was changed or removed." if broken
            else "Each entry is chained to the one before it. The chain is complete."
        )

    def verify_evidence(self) -> Optional[str]:
        """Check in the background that no evidence file changed."""
        if self._verify_job is None:
            self.verify_btn.setEnabled(False)
            self.banner.set_notice("Reading the evidence files again…", kind="info")
            self._verify_job = self._job_manager.submit(lambda cancel=None: evidence.verify(self._db_path, cancel=cancel))
        return self._verify_job

    def _on_verified(self, job_id: str, files) -> None:
        if job_id != self._verify_job:
            return
        self._verify_job = None
        self._show_evidence(files)
        bad = [Path(f["file_path"]).name for f in files if f.get("state") not in (evidence.UNCHANGED, evidence.LIVE)]
        text = f"Check these files: {', '.join(bad[:5])}. See the State column." if bad else f"All {len(files)} evidence file(s) are unchanged."
        self.banner.set_notice(text, kind="danger" if bad else "ok")

    def _on_verify_failed(self, job_id: str, error: str) -> None:
        if job_id == self._verify_job:
            self._verify_job = None
            self.verify_btn.setEnabled(True)
            self.banner.set_notice(f"The evidence could not be checked. {error}", kind="danger")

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

    @property
    def has_story(self) -> bool:
        return bool(self._stories)

    def _explain_story(self) -> None:
        if story := self._chosen_story():
            text = explain_story(story)
            self.explain_requested.emit("The attack in plain words", text, summary_prompt(text, "one attack, step by step"))

    def _chosen_story(self) -> Optional[Story]:
        index = self.story_box.currentIndex()
        return self._stories[index] if 0 <= index < len(self._stories) else None

    def _show_story(self) -> None:
        story = self._chosen_story()
        self.explain_btn.setEnabled(story is not None)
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
        terms = parse(self.tl_search.text(), ("severity", "source", "type"))
        entries = [
            e for e in entries
            if matches(terms, f"{e.title} {e.description} {e.source}".lower(), {"severity": e.severity, "source": e.source, "type": e.type}, e.timestamp)
        ]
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
            try:
                self.export_report(Path(path), kind)
            except OSError as exc:
                self.banner.set_notice(f"The report could not be saved. {explain_error(exc)}", kind="danger")

    def export_report(self, target: Path, kind: str) -> Path:
        """Write findings, attack stories, and related findings to a file."""
        exporter = ReportExporter(output_dir=target.parent)
        export = {"json": exporter.export_json, "html": exporter.export_html, "pdf": exporter.export_pdf}[kind]
        with get_connection(self._db_path) as conn:
            data = report_data(self._findings, evidence.evidence_files(conn), evidence.activity(conn))
            path = Path(export(data, target.stem))
            evidence.record(conn, "Report exported", f"{path} (SHA-256 {sha256_file(path)})")
        self._show_evidence()
        self.report_exported.emit()
        note = " No PDF engine was found, so it is a web page you can print." if kind == "pdf" and path.suffix != ".pdf" else ""
        self.banner.set_notice(f"Report saved to {path}.{note}", kind="ok")
        return path
