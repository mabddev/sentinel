"""Threat Intelligence & local Tor relay matching panel for SENTINEL.

Operates strictly against local SQLite tables (``tor_snapshots``,
``tor_relays``, ``ioc_datasets``, ``ioc_indicators``, ``ioc_matches``).
No external lookups are performed; optional VirusTotal enrichment is not yet
implemented and is clearly noted in the UI.
"""

from __future__ import annotations

import csv
from datetime import datetime, timezone
from pathlib import Path

from PySide6.QtCore import Signal
from PySide6.QtWidgets import (
    QFileDialog,
    QHeaderView,
    QPushButton,
    QTableWidget,
    QTableWidgetItem,
    QTabWidget,
    QVBoxLayout,
    QWidget,
)

from sentinel.core.database import get_connection
from sentinel.core.logging import get_logger
from sentinel.gui.widgets import NoticeBanner, PageHeader
from sentinel.modules.network.extraction import normalize_ip

log = get_logger(__name__)


class ThreatIntelPanel(QWidget):
    """Local IOC datasets, Tor exit-relay snapshots, and offline matching."""

    data_changed = Signal()

    def __init__(self, db_path: Path, parent=None):
        super().__init__(parent)
        self._db_path = Path(db_path)
        self._setup_ui()
        self.refresh()

    def _setup_ui(self) -> None:
        root = QVBoxLayout(self)
        root.setContentsMargins(20, 18, 20, 16)
        root.setSpacing(10)

        header = PageHeader(
            "Threat Intelligence",
            "Import local Tor relay snapshots and IOC lists, then match them against stored evidence offline.",
        )
        self.import_tor_btn = QPushButton("Import Tor relay list…")
        self.import_tor_btn.clicked.connect(self._import_tor_dialog)
        self.import_ioc_btn = QPushButton("Import IOC list…")
        self.import_ioc_btn.clicked.connect(self._import_ioc_dialog)
        self.match_btn = QPushButton("Run local match")
        self.match_btn.setObjectName("primaryButton")
        self.match_btn.clicked.connect(self.run_local_match)

        header.add_action(self.import_tor_btn)
        header.add_action(self.import_ioc_btn)
        header.add_action(self.match_btn)
        root.addWidget(header)

        self.banner = NoticeBanner(
            "Offline-only matching is active. Optional online enrichment (e.g. VirusTotal) "
            "is not yet implemented and no indicators leave this machine.",
            kind="info",
        )
        root.addWidget(self.banner)

        self.tabs = QTabWidget()

        self.matches_table = self._make_table(["Matched value", "Match type", "Source file", "Reference", "Timestamp"])
        self.tabs.addTab(self.matches_table, "Matches")

        self.ioc_table = self._make_table(["Type", "Value", "Confidence", "Source", "Dataset"])
        self.tabs.addTab(self.ioc_table, "IOC indicators")

        self.tor_table = self._make_table(["IP address", "Exit relay", "Nickname", "Snapshot date", "Source"])
        self.tabs.addTab(self.tor_table, "Tor relays")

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

    def _import_tor_dialog(self) -> None:
        path, _ = QFileDialog.getOpenFileName(
            self, "Import Tor relay IP list", "", "Text/CSV (*.txt *.csv);;All files (*)"
        )
        if not path:
            return
        self.import_tor_file(Path(path))

    def import_tor_file(self, file_path: Path) -> int:
        """Import one IP per line (or CSV first column) into ``tor_relays``."""
        ips: list[str] = []
        for raw_line in file_path.read_text(encoding="utf-8", errors="replace").splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#"):
                continue
            token = line.split(",")[0].strip()
            ip = normalize_ip(token)
            if ip:
                ips.append(ip)

        now = datetime.now(timezone.utc).isoformat()
        with get_connection(self._db_path) as conn:
            conn.execute("BEGIN")
            try:
                cur = conn.execute(
                    """
                    INSERT INTO tor_snapshots (snapshot_date, source, import_time, record_count, status)
                    VALUES (?, ?, ?, ?, 'imported')
                    """,
                    (now[:10], str(file_path.name), now, len(ips)),
                )
                snap_id = cur.lastrowid
                for ip in ips:
                    conn.execute(
                        "INSERT INTO tor_relays (snapshot_id, ip_address, is_exit) VALUES (?, ?, 1)",
                        (snap_id, ip),
                    )
                conn.execute("COMMIT")
            except Exception:
                conn.execute("ROLLBACK")
                raise

        self.banner.set_notice(f"Imported {len(ips)} Tor exit relay IPs from {file_path.name}.", kind="ok")
        self.refresh()
        self.data_changed.emit()
        return len(ips)

    def _import_ioc_dialog(self) -> None:
        path, _ = QFileDialog.getOpenFileName(
            self, "Import local IOC list (CSV or plain text)", "", "CSV/Text (*.csv *.txt);;All files (*)"
        )
        if not path:
            return
        self.import_ioc_file(Path(path))

    def import_ioc_file(self, file_path: Path) -> int:
        """Import CSV (``type,value,confidence,source``) or plain indicator lines."""
        rows: list[tuple[str, str, str, str]] = []
        text = file_path.read_text(encoding="utf-8", errors="replace")
        if file_path.suffix.lower() == ".csv":
            reader = csv.DictReader(text.splitlines())
            if reader.fieldnames and "value" in [f.lower() for f in reader.fieldnames]:
                for rec in reader:
                    norm = {k.lower().strip(): (v or "").strip() for k, v in rec.items() if k}
                    val = norm.get("value", "")
                    if not val:
                        continue
                    itype = norm.get("type") or norm.get("indicator_type") or self._guess_type(val)
                    rows.append((itype, val.lower(), norm.get("confidence", "medium"), norm.get("source", file_path.name)))
            else:
                for line in csv.reader(text.splitlines()):
                    if not line or not line[0].strip():
                        continue
                    if len(line) >= 2:
                        rows.append((line[0].strip().lower(), line[1].strip().lower(), line[2].strip() if len(line) > 2 else "medium", file_path.name))
                    else:
                        val = line[0].strip()
                        rows.append((self._guess_type(val), val.lower(), "medium", file_path.name))
        else:
            for raw in text.splitlines():
                val = raw.strip()
                if not val or val.startswith("#"):
                    continue
                rows.append((self._guess_type(val), val.lower(), "medium", file_path.name))

        now = datetime.now(timezone.utc).isoformat()
        with get_connection(self._db_path) as conn:
            conn.execute("BEGIN")
            try:
                cur = conn.execute(
                    """
                    INSERT INTO ioc_datasets (name, source, import_time, indicator_count, status)
                    VALUES (?, ?, ?, ?, 'imported')
                    """,
                    (file_path.stem, file_path.name, now, len(rows)),
                )
                ds_id = cur.lastrowid
                for itype, val, conf, src in rows:
                    conn.execute(
                        """
                        INSERT INTO ioc_indicators (dataset_id, indicator_type, value, confidence, source)
                        VALUES (?, ?, ?, ?, ?)
                        """,
                        (ds_id, itype, val, conf, src),
                    )
                conn.execute("COMMIT")
            except Exception:
                conn.execute("ROLLBACK")
                raise

        self.banner.set_notice(f"Imported {len(rows)} IOC indicators from {file_path.name}.", kind="ok")
        self.refresh()
        self.data_changed.emit()
        return len(rows)

    @staticmethod
    def _guess_type(value: str) -> str:
        if normalize_ip(value):
            return "ip"
        if value.startswith(("http://", "https://")):
            return "url"
        if len(value) in (32, 40, 64, 128) and all(c in "0123456789abcdefABCDEF" for c in value):
            return "hash"
        return "domain"

    def run_local_match(self) -> int:
        """Match stored events, conversations, and DNS queries against local IOCs."""
        if not self._db_path.exists():
            self.banner.set_notice("Database not initialized yet.", kind="warn")
            return 0
        new_matches = 0
        with get_connection(self._db_path) as conn:
            indicators = conn.execute("SELECT id, indicator_type, value FROM ioc_indicators").fetchall()
            ip_map = {r["value"].lower(): r["id"] for r in indicators if r["indicator_type"] == "ip"}
            dom_map = {r["value"].lower(): r["id"] for r in indicators if r["indicator_type"] == "domain"}

            conn.execute("BEGIN")
            try:
                conn.execute("DELETE FROM ioc_matches")
                if ip_map:
                    events = conn.execute(
                        "SELECT id, timestamp, source_ip, destination_ip, source FROM events"
                    ).fetchall()
                    for ev in events:
                        for field_ip in (ev["source_ip"], ev["destination_ip"]):
                            if field_ip and field_ip.lower() in ip_map:
                                conn.execute(
                                    """
                                    INSERT INTO ioc_matches
                                        (indicator_id, matched_value, match_type, source_file, record_reference, timestamp)
                                    VALUES (?, ?, 'event', ?, ?, ?)
                                    """,
                                    (ip_map[field_ip.lower()], field_ip, ev["source"] or "", f"event:{ev['id']}", ev["timestamp"]),
                                )
                                new_matches += 1

                    convs = conn.execute(
                        "SELECT id, src_ip, dst_ip, first_seen FROM conversations"
                    ).fetchall()
                    for cv in convs:
                        for field_ip in (cv["src_ip"], cv["dst_ip"]):
                            if field_ip and field_ip.lower() in ip_map:
                                conn.execute(
                                    """
                                    INSERT INTO ioc_matches
                                        (indicator_id, matched_value, match_type, source_file, record_reference, timestamp)
                                    VALUES (?, ?, 'conversation', 'pcap', ?, ?)
                                    """,
                                    (ip_map[field_ip.lower()], field_ip, f"conversation:{cv['id']}", cv["first_seen"]),
                                )
                                new_matches += 1

                if dom_map:
                    dns_rows = conn.execute(
                        "SELECT id, query_name, timestamp FROM dns_queries"
                    ).fetchall()
                    for dq in dns_rows:
                        qname = (dq["query_name"] or "").lower()
                        if qname in dom_map:
                            conn.execute(
                                """
                                INSERT INTO ioc_matches
                                    (indicator_id, matched_value, match_type, source_file, record_reference, timestamp)
                                VALUES (?, ?, 'dns', 'pcap', ?, ?)
                                """,
                                (dom_map[qname], dq["query_name"], f"dns:{dq['id']}", dq["timestamp"]),
                            )
                            new_matches += 1
                conn.execute("COMMIT")
            except Exception:
                conn.execute("ROLLBACK")
                raise

            tor_hits = 0
            tor_ips = {
                r["ip_address"].lower()
                for r in conn.execute("SELECT ip_address FROM tor_relays").fetchall()
                if r["ip_address"]
            }
            if tor_ips:
                ev_ips = conn.execute("SELECT source_ip, destination_ip FROM events").fetchall()
                for ev in ev_ips:
                    if (ev["source_ip"] and ev["source_ip"].lower() in tor_ips) or (
                        ev["destination_ip"] and ev["destination_ip"].lower() in tor_ips
                    ):
                        tor_hits += 1
                cv_ips = conn.execute("SELECT src_ip, dst_ip FROM conversations").fetchall()
                for cv in cv_ips:
                    if (cv["src_ip"] and cv["src_ip"].lower() in tor_ips) or (
                        cv["dst_ip"] and cv["dst_ip"].lower() in tor_ips
                    ):
                        tor_hits += 1

        self.banner.set_notice(
            f"Local match complete: {new_matches} IOC match(es) stored, {tor_hits} Tor relay sighting(s) checked.",
            kind="ok" if (new_matches == 0 and tor_hits == 0) else "warn",
        )
        self.refresh()
        self.data_changed.emit()
        return new_matches

    def refresh(self) -> None:
        if not self._db_path.exists():
            return
        try:
            with get_connection(self._db_path) as conn:
                matches = conn.execute(
                    "SELECT matched_value, match_type, source_file, record_reference, timestamp FROM ioc_matches ORDER BY id DESC LIMIT 2000"
                ).fetchall()
                iocs = conn.execute(
                    """
                    SELECT i.indicator_type, i.value, i.confidence, i.source, d.name AS dataset
                    FROM ioc_indicators i
                    LEFT JOIN ioc_datasets d ON d.id = i.dataset_id
                    ORDER BY i.id DESC LIMIT 2000
                    """
                ).fetchall()
                tors = conn.execute(
                    """
                    SELECT r.ip_address, r.is_exit, r.nickname, s.snapshot_date, s.source
                    FROM tor_relays r
                    LEFT JOIN tor_snapshots s ON s.id = r.snapshot_id
                    ORDER BY r.id DESC LIMIT 2000
                    """
                ).fetchall()

            self._fill_table(
                self.matches_table,
                [[m["matched_value"], m["match_type"], m["source_file"], m["record_reference"], m["timestamp"]] for m in matches],
            )
            self._fill_table(
                self.ioc_table,
                [[i["indicator_type"], i["value"], i["confidence"], i["source"], i["dataset"]] for i in iocs],
            )
            self._fill_table(
                self.tor_table,
                [[t["ip_address"], "Yes" if t["is_exit"] else "No", t["nickname"] or "", t["snapshot_date"], t["source"]] for t in tors],
            )
        except Exception:
            log.debug("Could not refresh threat intel tables", exc_info=True)

    @staticmethod
    def _fill_table(table: QTableWidget, rows: list[list]) -> None:
        table.setRowCount(len(rows))
        for r, vals in enumerate(rows):
            for c, v in enumerate(vals):
                table.setItem(r, c, QTableWidgetItem(str(v or "")))
