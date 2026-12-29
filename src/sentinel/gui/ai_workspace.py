"""What the AI assistant can see and do in the main window.

Reading is free; anything that brings a new file into SENTINEL asks the user
first, and tools and lookups are only filled in, never started.
"""

from __future__ import annotations

import gzip
import json
from collections import Counter
from itertools import islice
from pathlib import Path
from typing import TYPE_CHECKING, Optional, Union

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QAbstractItemView,
    QComboBox,
    QLineEdit,
    QMessageBox,
    QPlainTextEdit,
    QTextEdit,
    QWidget,
)

from sentinel.core.database import get_connection
from sentinel.models.finding import Finding
from sentinel.modules.correlation.story import build_stories
from sentinel.modules.network.pcap_parser import PcapParser

if TYPE_CHECKING:
    from sentinel.gui.main_window import MainWindow

CAPTURE_SUFFIXES = {".pcap", ".pcapng", ".cap"}
_LINES = 120
_ROWS = 25
_UNREADABLE_PAGES = {"ai", "settings"}


class ActionError(Exception):
    """The action could not be done; the message is shown to the model."""


def _integer(value: object, name: str) -> int:
    try:
        return int(str(value).lstrip("ecEC#"))
    except ValueError:
        raise ActionError(f"'{name}' must be a number.") from None


def _short(value: object, limit: int = 300) -> str:
    text = " ".join(str(value if value is not None else "").split())
    return text if len(text) <= limit else text[:limit] + "…"


class AIWorkspace:
    """Connects the assistant to the panels of one main window."""

    def __init__(self, window: "MainWindow"):
        self._window = window

    # ------------------------------------------------------------------ #
    # Overview sent with every prompt
    # ------------------------------------------------------------------ #
    def overview(self) -> str:
        """Describe the open page, files, findings, and running tasks."""
        w = self._window
        lines = [
            f"Page before the assistant: {w.last_page}",
            f"Pages: {', '.join(w.pages())}",
            f"Running tasks: {'; '.join(self.tasks()) or 'none'}",
        ]
        finding = w.detections_panel.current_finding()
        if finding:
            lines.append(f"Selected finding: #{finding['id']} {_short(finding['title'])}")
        if w.log_viewer.search.text():
            lines.append(f"Log filter: {_short(w.log_viewer.search.text())}")
        if w.tool_center_panel.title_label.text():
            lines.append(f"Selected tool: {w.tool_center_panel.title_label.text()} ({w.tool_center_panel.run_status.text()})")
        with get_connection(w.detection.db_path) as conn:
            logs = conn.execute(
                "SELECT id, file_path, parser_name, record_count FROM evidence ORDER BY id DESC LIMIT 25"
            ).fetchall()
            captures = conn.execute(
                "SELECT MAX(id) AS id, file_path, packet_count FROM pcap_captures GROUP BY file_hash ORDER BY 1 DESC LIMIT 25"
            ).fetchall()
            levels = conn.execute(
                "SELECT severity, COUNT(*) AS n FROM findings WHERE status != 'dismissed' GROUP BY severity"
            ).fetchall()
        lines.append("Log files: " + ("; ".join(
            f"e{r['id']} {Path(r['file_path']).name} ({r['record_count']} events, {r['parser_name']})" for r in logs
        ) or "none"))
        lines.append("Captures: " + ("; ".join(
            f"c{r['id']} {Path(r['file_path']).name} ({r['packet_count']} packets)" for r in captures
        ) or "none"))
        lines.append("Open findings: " + (", ".join(f"{r['n']} {r['severity']}" for r in levels) or "none"))
        return "\n".join(lines)

    def tasks(self) -> list[str]:
        """Return a description of everything running in the background."""
        w = self._window
        panels = (
            w.log_viewer, w.network_panel, w.detections_panel, w.monitor_panel,
            w.tool_center_panel, w.threat_intel_panel, w.hash_panel,
        )
        return [p.current_task for p in panels if p.current_task]

    # ------------------------------------------------------------------ #
    # Reading (called from a background job; must not touch widgets)
    # ------------------------------------------------------------------ #
    def read(self, name: str, args: dict) -> str:
        """Run one of the read actions and return its result as text."""
        try:
            return getattr(self, f"_{name}")(args)
        except ActionError as exc:
            return f"Error: {exc}"
        except (OSError, EOFError) as exc:
            return f"Error: could not read the file: {exc}"

    def _connect(self):
        return get_connection(self._window.detection.db_path)

    def _list_findings(self, args: dict) -> str:
        severity, search = str(args.get("severity") or "").lower(), str(args.get("search") or "")
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT id, severity, status, title, source_file FROM findings
                WHERE (? = '' OR severity = ?)
                  AND (instr(lower(title || ' ' || coalesce(explanation, '') || ' ' || coalesce(observed_data, '')), lower(?)) > 0)
                ORDER BY CASE severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2
                         WHEN 'low' THEN 3 ELSE 4 END, id DESC
                LIMIT 61
                """,
                (severity, severity, search),
            ).fetchall()
        lines = [f"#{r['id']} [{r['severity']}, {r['status']}] {_short(r['title'])} ({Path(r['source_file'] or '-').name})" for r in rows[:60]]
        if len(rows) > 60:
            lines.append("More exist; narrow the search.")
        return "\n".join(lines) or "No findings match."

    def _read_finding(self, args: dict) -> str:
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM findings WHERE id = ?", (_integer(args.get("id"), "id"),)).fetchone()
        if row is None:
            raise ActionError("There is no finding with that ID.")
        keys = (
            "id", "title", "severity", "confidence", "status", "explanation", "interpretation", "observed_data",
            "source_file", "record_reference", "detection_rule", "timestamp",
        )
        return "\n".join(f"{k}: {row[k]}" for k in keys if row[k])

    def _attack_stories(self, _args: dict) -> str:
        findings = []
        for row in self._window.detection.list_findings(detections_only=False):
            data = row["observed_data"]
            findings.append(Finding(
                finding_id=row["finding_id"], category=row["category"], severity=row["severity"], confidence=row["confidence"],
                title=f"#{row['id']} {row['title']}", explanation=row["explanation"], observed_data=data, source_file=row["source_file"],
                timestamp=row["timestamp"], status=row["status"], source_ip=data.get("source_ip"), hostname=data.get("hostname"),
            ))
        return "\n\n".join(s.as_text() for s in build_stories(findings)[:8]) or "No findings are connected."

    def _search_events(self, args: dict) -> str:
        text = str(args.get("text") or "")
        evidence = _integer(args["file"], "file") if args.get("file") else None
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT id, evidence_id, timestamp, source, event_id, username, source_ip, message FROM events
                WHERE (? IS NULL OR evidence_id = ?)
                  AND instr(lower(coalesce(message, '') || ' ' || coalesce(raw_event, '') || ' ' || coalesce(source_ip, '')
                      || ' ' || coalesce(destination_ip, '') || ' ' || coalesce(username, '') || ' '
                      || coalesce(hostname, '') || ' ' || coalesce(event_id, '')), lower(?)) > 0
                ORDER BY timestamp LIMIT 41
                """,
                (evidence, evidence, text),
            ).fetchall()
        lines = [
            f"e{r['evidence_id']} {r['timestamp'] or '-'} user={r['username'] or '-'} ip={r['source_ip'] or '-'} "
            f"id={r['event_id'] or '-'}: {_short(r['message'], 220)}"
            for r in rows[:40]
        ]
        if len(rows) > 40:
            lines.append("More events match; use a more specific text.")
        return "\n".join(lines) or "No events match."

    def _imported_path(self, table: str, args: dict) -> Path:
        # Only files the user already imported can be read this way.
        with self._connect() as conn:
            row = conn.execute(
                f"SELECT file_path FROM {table} WHERE id = ?", (_integer(args.get("file"), "file"),)
            ).fetchone()
        if row is None:
            raise ActionError("There is no imported file with that ID.")
        return Path(row["file_path"])

    def _read_file(self, args: dict) -> str:
        if str(args.get("file") or "").lower().startswith("c"):
            raise ActionError("That is a capture; use read_capture.")
        path = self._imported_path("evidence", args)
        start = max(1, _integer(args.get("start_line") or 1, "start_line"))
        opener = gzip.open if path.suffix.lower() == ".gz" else open
        with opener(path, "rb") as f:
            if b"\0" in f.read(1024):
                raise ActionError("That file is binary; use search_events.")
            f.seek(0)
            # Bounded reads, so one enormous line cannot fill memory.
            numbered = enumerate(iter(lambda: f.readline(1_000_000), b""), start=1)
            chosen = list(islice(numbered, start - 1, start - 1 + _LINES + 1))
        lines = [f"{n}: {_short(line.decode('utf-8', errors='replace'), 500)}" for n, line in chosen[:_LINES]]
        if len(chosen) > _LINES:
            lines.append(f"The file continues; use start_line {start + _LINES}.")
        return "\n".join(lines) or "There are no lines there."

    def _read_capture(self, args: dict) -> str:
        path = self._imported_path("pcap_captures", args)
        capture_id = _integer(args.get("file"), "file")
        with self._connect() as conn:
            talk = conn.execute(
                "SELECT * FROM conversations WHERE capture_id = ? ORDER BY byte_count DESC LIMIT 25", (capture_id,)
            ).fetchall()
            dns = conn.execute(
                "SELECT query_name, COUNT(*) AS n FROM dns_queries WHERE capture_id = ? GROUP BY query_name ORDER BY n DESC LIMIT 30",
                (capture_id,),
            ).fetchall()
        lines = [f"Capture {path.name}", "Largest conversations:"]
        lines += [
            f"  {r['src_ip']}:{r['src_port'] or '-'} -> {r['dst_ip']}:{r['dst_port'] or '-'} {r['protocol']} "
            f"{r['packet_count']} packets, {r['byte_count']} bytes, {r['first_seen']} to {r['last_seen']}"
            for r in talk
        ]
        lines.append("DNS names: " + (", ".join(f"{_short(r['query_name'], 100)} ({r['n']})" for r in dns) or "none"))
        if path.is_file():
            web = Counter(
                f"{r.get('kind')} {r.get('src_ip')} -> {_short(r.get('host'), 100)} {_short(r.get('request'), 120)}"
                for r in PcapParser().parse(path, keep_packets=0).http_requests
            )
            lines += ["Web requests:", *(f"  {text} ({n})" for text, n in web.most_common(30))]
        return "\n".join(lines)

    # ------------------------------------------------------------------ #
    # Acting on the window (GUI thread)
    # ------------------------------------------------------------------ #
    def act(self, name: str, args: dict) -> Union[str, "PendingJob"]:
        """Run a window action.  A :class:`PendingJob` means: wait for that job."""
        try:
            return getattr(self, f"_{name}")(args)
        except ActionError as exc:
            return f"Error: {exc}"

    def _page_key(self, args: dict) -> str:
        wanted = str(args.get("page") or "").strip().lower()
        for key, label in self._window.pages().items():
            if wanted in (key, label.lower()):
                return key
        raise ActionError(f"Unknown page. Pages: {', '.join(self._window.pages())}.")

    def _open_page(self, args: dict) -> str:
        key = self._page_key(args)
        self._window.show_page(key)
        return f"The {key} page is now open."

    def _read_page(self, args: dict) -> str:
        key = self._page_key(args)
        if key in _UNREADABLE_PAGES:
            raise ActionError("That page cannot be read.")
        return page_text(self._window.page(key)) or "The page is empty."

    def _show_finding(self, args: dict) -> str:
        if not self._window.detections_panel.select_finding(_integer(args.get("id"), "id")):
            raise ActionError("The Detections page has no finding with that ID; others are on the investigations page.")
        self._window.show_page("detections")
        return "The finding is now shown to the user."

    def _filter_logs(self, args: dict) -> str:
        viewer = self._window.log_viewer
        viewer.search.setText(str(args.get("text") or ""))
        viewer.tabs.setCurrentIndex(0)
        self._window.show_page("logs")
        return viewer.status.text()

    def _open_tool(self, args: dict) -> str:
        panel = self._window.tool_center_panel
        if not panel.prepare_tool(str(args.get("tool") or ""), args.get("values")):
            raise ActionError(f"Unknown tool. Tools: {', '.join(panel.tool_ids())}.")
        self._window.show_page("tools")
        return f"The form is filled in; the user must press Run. Command: {panel.cmd_preview.text()}\nFields: {', '.join(panel.field_keys())}"

    def _look_up(self, args: dict) -> str:
        self._window.open_lookup(_short(args.get("indicator"), 2000))
        return "The lookup is filled in; the user must press Look up."

    def _open_file(self, args: dict) -> Union[str, "PendingJob"]:
        path = Path(str(args.get("path") or "")).expanduser()
        if not path.is_absolute() or not path.is_file():
            raise ActionError("No such file. Give the full path to an existing file.")
        capture = path.suffix.lower() in CAPTURE_SUFFIXES
        panel = self._window.network_panel if capture else self._window.log_viewer
        if panel.current_task:
            raise ActionError("Another file is still being imported; try again when it is done.")
        question = (
            f"The AI assistant wants to open this file:\n\n{path}\n\n"
            "It will be imported into SENTINEL, and the assistant will be able to read it."
        )
        answer = QMessageBox.question(
            self._window, "Open file for the assistant?", question, QMessageBox.Yes | QMessageBox.No, QMessageBox.No
        )
        if answer != QMessageBox.Yes:
            return "The user declined to open this file."
        self._window.show_page("network" if capture else "logs")
        return PendingJob(panel.parse_capture(path) if capture else panel.import_file(path), panel.banner)

    def _scan_evidence(self, _args: dict) -> Union[str, "PendingJob"]:
        panel = self._window.detections_panel
        if panel.current_task:
            raise ActionError("A scan is already running.")
        return PendingJob(panel.scan(), panel.banner)


class PendingJob:
    """A background job whose outcome its panel will show in ``banner``."""

    def __init__(self, job_id: str, banner):
        self.job_id = job_id
        self._banner = banner

    def outcome(self) -> str:
        return self._banner.text()


def page_text(page: QWidget) -> str:
    """Return the tables, text boxes, and form values of a page as text."""
    parts: list[str] = []
    for widget in page.findChildren(QWidget):
        if isinstance(widget, QAbstractItemView):
            if not isinstance(widget.parent(), QComboBox) and _is_popup(widget) is False:
                parts.append(_table_text(widget))
        elif isinstance(widget, (QPlainTextEdit, QTextEdit)):
            text = widget.toPlainText().strip()
            parts.append(f"Text box:\n{text[:3000]}" if text else "")
        elif isinstance(widget, QLineEdit) and widget.echoMode() == QLineEdit.Normal:  # never key fields
            text = widget.text().strip()
            if text and not isinstance(widget.parent(), QAbstractItemView):
                parts.append(f"Field: {_short(text)}")
    return "\n\n".join(p for p in parts if p)


def _is_popup(widget: QWidget) -> bool:
    """Tell a drop-down list's pop-up from a table on the page."""
    parent: Optional[QWidget] = widget
    while parent is not None:
        if isinstance(parent, QComboBox):
            return True
        parent = parent.parentWidget()
    return False


def _table_text(view: QAbstractItemView) -> str:
    model = view.model()
    if model is None or not model.rowCount():
        return ""
    columns = range(model.columnCount())
    header = " | ".join(str(model.headerData(c, Qt.Horizontal) or "") for c in columns)
    rows = [
        " | ".join(_short(model.index(r, c).data(), 120) for c in columns) for r in range(min(model.rowCount(), _ROWS))
    ]
    note = f"(first {_ROWS} of {model.rowCount()} rows)" if model.rowCount() > _ROWS else ""
    return "\n".join(x for x in [f"Table: {header}", *rows, note] if x)
