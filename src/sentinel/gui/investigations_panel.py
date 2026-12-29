"""Investigations panel for SENTINEL.

Unifies findings review, rule-based correlation (:class:`CorrelationEngine`),
chronological timeline construction (:class:`InvestigationTimeline`), and
report export (:class:`ReportExporter`).
"""

from __future__ import annotations

import json
import uuid
from datetime import datetime, timezone
from pathlib import Path

from PySide6.QtWidgets import (
    QComboBox,
    QFileDialog,
    QFormLayout,
    QGroupBox,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QPushButton,
    QTableWidget,
    QTableWidgetItem,
    QTabWidget,
    QVBoxLayout,
    QWidget,
)

from sentinel.core.database import get_connection
from sentinel.core.logging import get_logger
from sentinel.gui.widgets import NoticeBanner, PageHeader, severity_item
from sentinel.models.event import NormalizedEvent
from sentinel.models.finding import Finding
from sentinel.modules.correlation.engine import CorrelationEngine
from sentinel.modules.correlation.reports import ReportExporter
from sentinel.modules.correlation.timeline import InvestigationTimeline

log = get_logger(__name__)


class InvestigationsPanel(QWidget):
    """Findings, rule-based correlation, timeline, and report export workspace."""

    def __init__(self, db_path: Path, parent=None):
        super().__init__(parent)
        self._db_path = Path(db_path)
        self._engine = CorrelationEngine()
        self._findings: list[Finding] = []
        self._events: list[NormalizedEvent] = []
        self._setup_ui()
        self.refresh()

    def _setup_ui(self) -> None:
        root = QVBoxLayout(self)
        root.setContentsMargins(20, 18, 20, 16)
        root.setSpacing(10)

        header = PageHeader(
            "Investigations",
            "Correlate findings transparently, build a chronological timeline, and export evidence-backed reports.",
        )
        self.refresh_btn = QPushButton("Refresh")
        self.refresh_btn.clicked.connect(self.refresh)
        self.correlate_btn = QPushButton("Run correlation")
        self.correlate_btn.setObjectName("primaryButton")
        self.correlate_btn.clicked.connect(self.run_correlation)
        header.add_action(self.refresh_btn)
        header.add_action(self.correlate_btn)
        root.addWidget(header)

        self.banner = NoticeBanner(
            "Correlations are deterministic and rule-based. Observed facts are preserved separately from interpretations.",
            kind="info",
        )
        root.addWidget(self.banner)

        self.tabs = QTabWidget()

        # --- Findings tab -------------------------------------------- #
        findings_tab = QWidget()
        ft_layout = QVBoxLayout(findings_tab)
        ft_layout.setContentsMargins(8, 8, 8, 8)
        ft_layout.setSpacing(8)

        self.findings_table = self._make_table(["Severity", "Confidence", "Category", "Title", "Source file", "Status", "Timestamp"])
        ft_layout.addWidget(self.findings_table, stretch=1)

        add_box = QGroupBox("Record manual finding")
        form = QFormLayout(add_box)
        row1 = QHBoxLayout()
        self.f_title = QLineEdit()
        self.f_title.setPlaceholderText("Finding title")
        self.f_cat = QLineEdit("manual_note")
        self.f_sev = QComboBox()
        self.f_sev.addItems(["info", "low", "medium", "high", "critical"])
        self.f_conf = QComboBox()
        self.f_conf.addItems(["low", "medium", "high"])
        row1.addWidget(self.f_title, stretch=2)
        row1.addWidget(self.f_cat, stretch=1)
        row1.addWidget(self.f_sev)
        row1.addWidget(self.f_conf)
        form.addRow("Title / Category / Severity / Conf:", row1)

        row2 = QHBoxLayout()
        self.f_expl = QLineEdit()
        self.f_expl.setPlaceholderText("Observed facts / explanation")
        self.f_ip = QLineEdit()
        self.f_ip.setPlaceholderText("Source IP (optional)")
        self.f_user = QLineEdit()
        self.f_user.setPlaceholderText("Username (optional)")
        add_btn = QPushButton("Add finding")
        add_btn.clicked.connect(self._add_manual_finding)
        row2.addWidget(self.f_expl, stretch=2)
        row2.addWidget(self.f_ip, stretch=1)
        row2.addWidget(self.f_user, stretch=1)
        row2.addWidget(add_btn)
        form.addRow("Explanation / IP / User:", row2)
        ft_layout.addWidget(add_box)
        self.tabs.addTab(findings_tab, "Findings")

        # --- Correlations tab ---------------------------------------- #
        self.clusters_table = self._make_table(["Severity", "Rule", "Title", "Finding count", "First seen", "Last seen", "Finding IDs"])
        self.tabs.addTab(self.clusters_table, "Correlations")

        # --- Timeline tab -------------------------------------------- #
        tl_tab = QWidget()
        tl_layout = QVBoxLayout(tl_tab)
        tl_layout.setContentsMargins(8, 8, 8, 8)
        tl_bar = QHBoxLayout()
        self.tl_type_combo = QComboBox()
        self.tl_type_combo.addItems(["all", "event", "finding"])
        self.tl_type_combo.currentIndexChanged.connect(self._rebuild_timeline)
        tl_bar.addWidget(QLabel("Show type:"))
        tl_bar.addWidget(self.tl_type_combo)
        tl_bar.addStretch(1)
        tl_layout.addLayout(tl_bar)

        self.timeline_table = self._make_table(["Timestamp", "Type", "Severity", "Source", "Title", "Description"])
        tl_layout.addWidget(self.timeline_table, stretch=1)
        self.tabs.addTab(tl_tab, "Timeline")

        # --- Export tab ---------------------------------------------- #
        exp_tab = QWidget()
        exp_layout = QVBoxLayout(exp_tab)
        exp_layout.setContentsMargins(12, 12, 12, 12)
        exp_form = QFormLayout()
        self.report_name_edit = QLineEdit("sentinel-investigation")
        exp_form.addRow("Report name:", self.report_name_edit)
        self.report_format_combo = QComboBox()
        self.report_format_combo.addItems(["html", "json", "pdf (falls back to HTML if PDF engine unavailable)"])
        exp_form.addRow("Format:", self.report_format_combo)
        exp_layout.addLayout(exp_form)

        exp_btn = QPushButton("Export report…")
        exp_btn.setObjectName("primaryButton")
        exp_btn.clicked.connect(self._export_report)
        exp_layout.addWidget(exp_btn)
        self.export_status = QLabel("Exports include findings, correlated clusters, and timeline entries.")
        self.export_status.setObjectName("pageSubtitle")
        self.export_status.setWordWrap(True)
        exp_layout.addWidget(self.export_status)
        exp_layout.addStretch(1)
        self.tabs.addTab(exp_tab, "Export report")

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
                f_rows = conn.execute(
                    "SELECT * FROM findings ORDER BY created_at DESC LIMIT 1000"
                ).fetchall()
                for r in f_rows:
                    obs = {}
                    try:
                        obs = json.loads(r["observed_data"] or "{}")
                    except Exception:
                        pass
                    self._findings.append(
                        Finding(
                            finding_id=r["finding_id"],
                            category=r["category"] or "",
                            severity=r["severity"] or "info",
                            confidence=r["confidence"] or "low",
                            title=r["title"] or "",
                            explanation=r["explanation"] or "",
                            observed_data=obs,
                            interpretation=r["interpretation"],
                            source_file=r["source_file"],
                            record_reference=r["record_reference"],
                            detection_rule=r["detection_rule"],
                            rule_version=r["rule_version"],
                            timestamp=r["timestamp"],
                            status=r["status"] or "new",
                            source_ip=obs.get("source_ip"),
                            username=obs.get("username"),
                            hostname=obs.get("hostname"),
                        )
                    )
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

        self.findings_table.setRowCount(len(self._findings))
        for i, f in enumerate(self._findings):
            vals = [f.severity, f.confidence, f.category, f.title, f.source_file or "", f.status, f.timestamp or ""]
            for c, v in enumerate(vals):
                self.findings_table.setItem(i, c, severity_item(v) if c == 0 else QTableWidgetItem(v))
        self._rebuild_timeline()

    def _add_manual_finding(self) -> None:
        title = self.f_title.text().strip()
        if not title:
            return
        fid = f"manual-{uuid.uuid4().hex[:10]}"
        now = datetime.now(timezone.utc).isoformat()
        obs = {}
        if self.f_ip.text().strip():
            obs["source_ip"] = self.f_ip.text().strip()
        if self.f_user.text().strip():
            obs["username"] = self.f_user.text().strip()
        with get_connection(self._db_path) as conn:
            conn.execute(
                """
                INSERT INTO findings
                    (finding_id, category, severity, confidence, title, explanation,
                     observed_data, timestamp, status, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'new', ?)
                """,
                (
                    fid,
                    self.f_cat.text().strip() or "manual_note",
                    self.f_sev.currentText(),
                    self.f_conf.currentText(),
                    title,
                    self.f_expl.text().strip(),
                    json.dumps(obs),
                    now,
                    now,
                ),
            )
        self.f_title.clear()
        self.f_expl.clear()
        self.refresh()
        self.banner.set_notice(f"Added finding '{title}'.", kind="ok")

    def run_correlation(self) -> int:
        clusters = self._engine.correlate(self._findings)
        self.clusters_table.setRowCount(len(clusters))
        for i, c in enumerate(clusters):
            vals = [
                c.severity,
                c.rule_id,
                c.title,
                str(len(c.finding_ids)),
                c.first_seen or "",
                c.last_seen or "",
                ", ".join(c.finding_ids),
            ]
            for col, v in enumerate(vals):
                self.clusters_table.setItem(i, col, QTableWidgetItem(v))
        self.tabs.setCurrentIndex(1)
        self.banner.set_notice(f"Correlation complete: {len(clusters)} cluster(s) found.", kind="ok")
        return len(clusters)

    def _rebuild_timeline(self) -> None:
        tl = InvestigationTimeline()
        for e in self._events:
            tl.add_event(e)
        for f in self._findings:
            tl.add_finding(f)
        kind = self.tl_type_combo.currentText()
        entries = tl.build() if kind == "all" else tl.filter_by_type(kind)
        self.timeline_table.setRowCount(len(entries))
        for i, entry in enumerate(entries):
            vals = [entry.timestamp, entry.type, entry.severity or "", entry.source, entry.title, entry.description]
            for c, v in enumerate(vals):
                self.timeline_table.setItem(i, c, QTableWidgetItem(v))

    def _export_report(self) -> None:
        out_dir = QFileDialog.getExistingDirectory(self, "Choose output directory for report")
        if not out_dir:
            return
        name = self.report_name_edit.text().strip() or "sentinel-investigation"
        fmt = self.report_format_combo.currentText()
        exporter = ReportExporter(output_dir=Path(out_dir))
        clusters = self._engine.correlate(self._findings)
        payload = {
            "findings": [f.to_dict() for f in self._findings],
            "correlations": [
                {
                    "cluster_id": c.cluster_id,
                    "title": c.title,
                    "rule_id": c.rule_id,
                    "severity": c.severity,
                    "finding_ids": c.finding_ids,
                }
                for c in clusters
            ],
            "event_count": len(self._events),
        }
        if fmt == "json":
            path = exporter.export_json(payload, name)
        elif fmt == "html":
            path = exporter.export_html(payload, name)
        else:
            path = exporter.export_pdf(payload, name)
        self.export_status.setText(f"Report saved to: {path}")
        self.banner.set_notice(f"Exported report to {path}.", kind="ok")
