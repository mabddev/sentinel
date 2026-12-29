"""Start page: what needs attention, what happened when, and what to do next."""

from __future__ import annotations

from pathlib import Path
from typing import Optional

from PySide6.QtCore import Signal
from PySide6.QtWidgets import (
    QGridLayout,
    QGroupBox,
    QHBoxLayout,
    QLabel,
    QPushButton,
    QScrollArea,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from sentinel.core.database import get_connection
from sentinel.core.logging import get_logger
from sentinel.gui.charts import RankChart, TimeChart, load_chart_data
from sentinel.gui.widgets import MetricTile, PageHeader, make_table, severity_item

log = get_logger(__name__)

_COUNTED = ("evidence", "events", "findings", "pcap_captures", "ioc_matches", "tor_matches")


class Dashboard(QWidget):
    """Overview of the stored evidence and findings."""

    navigate_requested = Signal(str)
    open_requested = Signal()  # choose logs or captures to open
    demo_requested = Signal()
    watch_requested = Signal()
    address_chosen = Signal(str)
    finding_requested = Signal(str)  # finding ID

    def __init__(self, db_path: Optional[Path] = None, parent: QWidget | None = None):
        super().__init__(parent)
        self._db_path = db_path
        self._top: list[str] = []
        self._setup_ui()
        self.refresh()

    def _setup_ui(self) -> None:
        root = QVBoxLayout(self)
        root.setContentsMargins(20, 18, 20, 16)
        root.setSpacing(14)
        header = PageHeader("Dashboard", "Open logs and packet captures to find attacks. You can also drop files anywhere on this window.")
        self.open_btn = QPushButton("Open files…")
        self.open_btn.setObjectName("primaryButton")
        self.open_btn.setToolTip("Open logs or packet captures (Ctrl+O)")
        self.open_btn.clicked.connect(self.open_requested)
        header.add_action(self.open_btn)
        root.addWidget(header)

        body = QWidget()
        page = QVBoxLayout(body)
        page.setContentsMargins(0, 0, 0, 0)
        page.setSpacing(14)
        area = QScrollArea()
        area.setFrameShape(QScrollArea.NoFrame)
        area.setWidgetResizable(True)
        area.setWidget(body)
        root.addWidget(area, stretch=1)

        # --- First steps, shown until there is evidence ----------------- #
        self.start_box = QGroupBox("Get started")
        grid = QGridLayout(self.start_box)
        grid.setColumnStretch(1, 1)
        for row, (label, signal, note) in enumerate((
            ("Open files…", self.open_requested, "Windows event logs, Linux and web server logs, JSON, CSV, or packet captures."),
            ("Try the demo", self.demo_requested, "Loads a made-up attack, so you can see what SENTINEL does. You can remove it later."),
            ("Watch this computer", self.watch_requested, "Checks this computer's logs as they are written and alerts you."),
        )):
            button = QPushButton(label)
            button.clicked.connect(signal)
            text = QLabel(note)
            text.setWordWrap(True)
            grid.addWidget(button, row, 0)
            grid.addWidget(text, row, 1)
        page.addWidget(self.start_box)

        tiles = QHBoxLayout()
        tiles.setSpacing(10)
        self.tile_findings = MetricTile("Open findings", "0")
        self.tile_evidence = MetricTile("Log files", "0")
        self.tile_events = MetricTile("Log events", "0")
        self.tile_pcaps = MetricTile("Captures", "0")
        self.tile_matches = MetricTile("Threat list and Tor matches", "0")
        for tile in (self.tile_findings, self.tile_evidence, self.tile_events, self.tile_pcaps, self.tile_matches):
            tiles.addWidget(tile)
        page.addLayout(tiles)

        self.attention_box = QGroupBox("Needs attention")
        attention = QVBoxLayout(self.attention_box)
        self.attention_table = make_table(["Severity", "Finding", "Status"], stretch=1)
        self.attention_table.setMaximumHeight(185)
        self.attention_table.setMinimumHeight(185)
        self.attention_table.cellDoubleClicked.connect(lambda row, _c: self.finding_requested.emit(self._top[row]))
        self.attention_empty = QLabel("No high or critical findings are open.")
        self.attention_empty.setObjectName("pageSubtitle")
        attention.addWidget(self.attention_table)
        attention.addWidget(self.attention_empty)
        links = QHBoxLayout()
        for label, key in (("Review all findings", "detections"), ("Follow the attack step by step", "investigations")):
            button = QPushButton(label)
            button.clicked.connect(lambda _checked=False, k=key: self.navigate_requested.emit(k))
            links.addWidget(button)
        links.addStretch(1)
        attention.addLayout(links)
        page.addWidget(self.attention_box)

        self.charts = QWidget()
        charts = QHBoxLayout(self.charts)
        charts.setContentsMargins(0, 0, 0, 0)
        charts.setSpacing(14)
        time_box = QGroupBox("Findings over time (UTC)")
        self.time_chart = TimeChart("No findings with a time yet.")
        QVBoxLayout(time_box).addWidget(self.time_chart)
        rank_box = QGroupBox("Addresses with the most findings")
        self.rank_chart = RankChart("No findings with an address yet.")
        self.rank_chart.activated.connect(self.address_chosen)
        QVBoxLayout(rank_box).addWidget(self.rank_chart)
        charts.addWidget(time_box, stretch=3)
        charts.addWidget(rank_box, stretch=2)
        page.addWidget(self.charts)
        page.addStretch(1)

    def set_db_path(self, db_path: Path) -> None:
        self._db_path = db_path
        self.refresh()

    def refresh(self) -> None:
        """Reload everything from the database."""
        counts = dict.fromkeys(_COUNTED, 0)
        top, times, attackers = [], [], []
        if self._db_path and Path(self._db_path).exists():
            try:
                with get_connection(Path(self._db_path)) as conn:
                    for table in counts:
                        where = " WHERE status != 'dismissed'" if table == "findings" else ""
                        counts[table] = conn.execute(f"SELECT COUNT(*) FROM {table}{where}").fetchone()[0]
                    top = conn.execute(
                        """
                        SELECT finding_id, severity, title, status FROM findings
                        WHERE severity IN ('critical', 'high') AND status != 'dismissed'
                        ORDER BY severity = 'critical' DESC, timestamp DESC LIMIT 5
                        """
                    ).fetchall()
                    times, attackers = load_chart_data(conn)
            except Exception:
                log.debug("Dashboard could not read %s", self._db_path, exc_info=True)
        self._top = [row["finding_id"] for row in top]
        self.attention_table.setRowCount(len(top))
        for r, row in enumerate(top):
            self.attention_table.setItem(r, 0, severity_item(row["severity"]))
            self.attention_table.setItem(r, 1, QTableWidgetItem(row["title"]))
            self.attention_table.setItem(r, 2, QTableWidgetItem(row["status"]))
        self.attention_table.setVisible(bool(top))
        self.attention_empty.setVisible(not top)
        self.time_chart.set_findings(times)
        self.rank_chart.set_counts(attackers)

        has_evidence = bool(counts["evidence"] or counts["pcap_captures"] or counts["findings"])
        self.start_box.setVisible(not has_evidence)
        self.attention_box.setVisible(has_evidence)
        self.charts.setVisible(bool(times))
        self.tile_evidence.set_value(f"{counts['evidence']:,}")
        self.tile_events.set_value(f"{counts['events']:,}")
        self.tile_findings.set_value(f"{counts['findings']:,}")
        self.tile_pcaps.set_value(f"{counts['pcap_captures']:,}")
        self.tile_matches.set_value(f"{counts['ioc_matches'] + counts['tor_matches']:,}")
