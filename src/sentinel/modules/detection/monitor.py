"""Watches logs while they are being written and reports attacks as they happen."""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import time
import uuid
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional, Protocol

from sentinel.core.database import get_connection
from sentinel.core.logging import get_logger
from sentinel.core.parser_registry import BaseParser
from sentinel.models.event import NormalizedEvent
from sentinel.models.evidence import EvidenceRecord
from sentinel.models.finding import Finding
from sentinel.modules.detection.log_rules import LogDetector
from sentinel.modules.detection.service import EVENT_QUERY, DetectionService, save_finding
from sentinel.modules.evidence import record
from sentinel.modules.logs.importer import insert_events, insert_evidence
from sentinel.modules.logs.parsers import is_compressed
from sentinel.modules.logs.parsers.evtx_parser import WindowsXmlParser, element_to_event
from sentinel.modules.logs.parsers.journal import JOURNALCTL, JournalFileParser, is_journal_entry, journal_event
from sentinel.modules.logs.parsers.login_records import LoginRecordParser, record_layout
from sentinel.modules.logs.parsers.text_parser import TextParser
from sentinel.modules.logs.preset import build_default_registry

log = get_logger(__name__)

_BAD_XML = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\ud800-\udfff\ufffe\uffff]|&#(?:x0*(?:[0-8bcBCeEfF]|1[0-9a-fA-F])|0*(?:[0-8]|1[124-9]|2\d|3[01]));")

READ_LIMIT = 4 * 1024 * 1024  # bytes per check, so a burst cannot fill memory
WINDOWS_LOGS = {
    "Security": "Security (logins, accounts)",
    "System": "System (services, cleared logs)",
    "Microsoft-Windows-Windows Defender/Operational": "Microsoft Defender",
    "Microsoft-Windows-PowerShell/Operational": "PowerShell commands",
    "Microsoft-Windows-Sysmon/Operational": "Sysmon (if installed)",
    "Application": "Application",
}
JOURNAL = "systemd journal"
# Logs of Linux and macOS programs -> what they hold.  Not every system has them all.
SYSTEM_LOGS = {
    "/var/log/auth.log": "Logins and sudo",
    "/var/log/secure": "Logins and sudo",
    "/var/log/syslog": "System messages",
    "/var/log/messages": "System messages",
    "/var/log/system.log": "System messages",
    "/var/log/audit/audit.log": "Audit log",
    "/var/log/btmp": "Failed logins",
    "/var/log/wtmp": "Logins",
    "/var/log/kern.log": "Kernel",
    "/var/log/ufw.log": "Firewall",
    "/var/log/firewalld": "Firewall",
    "/var/log/fail2ban.log": "Fail2ban",
    "/var/log/apache2/access.log": "Apache requests",
    "/var/log/apache2/error.log": "Apache errors",
    "/var/log/httpd/access_log": "Apache requests",
    "/var/log/httpd/error_log": "Apache errors",
    "/var/log/nginx/access.log": "nginx requests",
    "/var/log/nginx/error.log": "nginx errors",
    "/var/log/mysql/error.log": "MySQL errors",
    "/var/log/suricata/eve.json": "Suricata alerts",
}
_MAIN_LOGS = (
    "/var/log/auth.log", "/var/log/secure", "/var/log/syslog", "/var/log/messages", "/var/log/system.log",
    "/var/log/audit/audit.log", "/var/log/apache2/access.log", "/var/log/httpd/access_log", "/var/log/nginx/access.log",
    "/var/log/suricata/eve.json",
)
NO_ACCESS = (
    "SENTINEL may not read {name}. Add yourself to the groups that may, then sign in again: "
    "sudo usermod -aG adm,systemd-journal $USER"
)


class Source(Protocol):
    """Something that can be asked for new events."""

    name: str
    parser: BaseParser

    def read(self) -> list[NormalizedEvent]: ...


class LogTail:
    """New lines of a log file, also after the file is replaced."""

    def __init__(self, path: Path):
        self.path = Path(path)
        self.name = self.path.name
        self.parser: BaseParser = TextParser()
        self._known = False  # whether the format is known; an empty file has none yet
        self._detect()
        info = self.path.stat()
        self._offset, self._file = info.st_size, info.st_ino

    def _detect(self) -> None:
        if self._known or not self.path.stat().st_size:
            return
        parser = build_default_registry().detect(self.path)
        if parser is None or type(parser).parse_line is BaseParser.parse_line or is_compressed(self.path):
            raise ValueError(f"{self.name} is not written line by line, so it cannot be watched. Open it in the Log Analyzer instead.")
        self.parser, self._known = parser, True

    def read(self) -> list[NormalizedEvent]:
        self._detect()
        info = self.path.stat()
        if info.st_ino != self._file or info.st_size < self._offset:  # replaced or emptied
            self._offset, self._file = 0, info.st_ino
        if info.st_size == self._offset:
            return []
        with self.path.open("rb") as f:
            f.seek(self._offset)
            data = f.read(READ_LIMIT)
        end = data.rfind(b"\n") + 1
        if not end:
            if len(data) < READ_LIMIT:
                return []  # the last line is not finished yet
            end = len(data)
        self._offset += end
        events = []
        for line in data[:end].decode("utf-8", "replace").splitlines():
            if line.strip():
                event = self.parser.parse_line(line, self.path, 0) or TextParser().parse_line(line, self.path, 0)
                if event:
                    event.line_number = None  # unknown: reading started at the end
                    events.append(event)
        return events


class LoginRecordTail:
    """New records of the binary files ``wtmp`` and ``btmp``."""

    def __init__(self, path: Path):
        self.path = Path(path)
        self.name = self.path.name
        self.parser: BaseParser = LoginRecordParser()
        with self.path.open("rb"):  # fails now if the file may not be read
            self._offset = self.path.stat().st_size

    def read(self) -> list[NormalizedEvent]:
        size = self.path.stat().st_size
        if size < self._offset:
            self._offset = 0
        if size == self._offset:
            return []
        with self.path.open("rb") as f:
            layout = record_layout(f.read(4096))
            if layout is None:
                return []
            f.seek(self._offset)
            data = f.read(READ_LIMIT // layout.size * layout.size)
        data = data[: len(data) // layout.size * layout.size]
        self._offset += len(data)
        return list(self.parser.parse_records(data, layout, self.path))


class JournalTail:
    """New entries of the systemd journal, the only log on many Linux systems."""

    def __init__(self):
        self.name = JOURNAL
        self.parser: BaseParser = JournalFileParser()
        self._since = f"--since=@{int(time.time())}"
        newest = self._query("--lines=1")
        self._cursor = newest[-1].get("__CURSOR") if newest else None

    def _query(self, *options: str) -> list[dict]:
        try:
            done = subprocess.run([*JOURNALCTL, *options], capture_output=True, timeout=30, stdin=subprocess.DEVNULL)
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise OSError(f"The systemd journal cannot be read: {exc}") from None
        if done.returncode and not done.stdout:
            reason = done.stderr.decode("utf-8", "replace").strip()
            if "permission" in reason.lower():
                raise PermissionError(NO_ACCESS.format(name="the systemd journal"))
            raise OSError(f"The systemd journal cannot be read: {reason[:200] or 'journalctl failed'}")
        entries = []
        for line in done.stdout.splitlines():
            try:
                entry = json.loads(line)
            except ValueError:
                continue
            if is_journal_entry(entry):
                entries.append(entry)
        return entries

    def read(self) -> list[NormalizedEvent]:
        entries = self._query(f"--after-cursor={self._cursor}" if self._cursor else self._since)
        if entries:
            self._cursor = entries[-1].get("__CURSOR") or self._cursor
        return [journal_event(entry, Path(JOURNAL), self.parser) for entry in entries]


class WindowsLogTail:
    """New events of a Windows event log, read with the built-in ``wevtutil``."""

    def __init__(self, channel: str):
        self.channel = channel
        self.name = f"Windows {channel.replace('Microsoft-Windows-', '').replace('/Operational', '')} log"
        self.parser: BaseParser = WindowsXmlParser()
        self._last = max((e.record_offset or 0 for e in self._query("/c:1", "/rd:true")), default=0)

    def _query(self, *options: str) -> list[NormalizedEvent]:
        command = ["wevtutil", "qe", self.channel, "/f:xml", "/e:Events", "/uni:true", *options]
        try:
            done = subprocess.run(
                command, capture_output=True, timeout=30, stdin=subprocess.DEVNULL,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise OSError(f"{self.name}: {exc}") from None
        if done.returncode == 5:
            raise PermissionError(f"{self.name} needs administrator rights. Close SENTINEL and start it with 'Run as administrator'.")
        if done.returncode:
            raise OSError(f"{self.name} is not available on this computer.")
        text = done.stdout.decode("utf-16", "replace").strip()
        if not text:
            return []
        try:
            root = ET.fromstring(text)
        except ET.ParseError:  # event text can hold characters that XML does not allow
            root = ET.fromstring(_BAD_XML.sub("", text))
        events = (element_to_event(e, Path(self.channel), self.parser) for e in root)
        return [e for e in events if e is not None]

    def read(self) -> list[NormalizedEvent]:
        events = self._query("/c:1000", f"/q:*[System[(EventRecordID>{self._last})]]")
        if events:
            self._last = max(e.record_offset or 0 for e in events)
        elif self._last:
            newest = max((e.record_offset or 0 for e in self._query("/c:1", "/rd:true")), default=0)
            if newest < self._last:  # the log was cleared and numbering began again
                self._last = 0
                return self.read()
        return events


def default_sources() -> list[str]:
    """Return the logs of this computer that are worth watching."""
    if sys.platform == "win32":
        return list(WINDOWS_LOGS)[:5]
    logs = [p for p in _MAIN_LOGS if os.access(p, os.R_OK)]
    if shutil.which("journalctl") and not any(p.endswith(("auth.log", "secure")) for p in logs):
        logs.insert(0, JOURNAL)  # it holds the logins that no readable file has
    return logs


def available_sources() -> dict[str, str]:
    """Return every log this computer has -> its name in the menu."""
    if sys.platform == "win32":
        return {channel: f"Windows log: {label}" for channel, label in WINDOWS_LOGS.items()}
    journal = {JOURNAL: "Systemd journal (all system messages)"} if shutil.which("journalctl") else {}
    return {**journal, **{path: f"{label}: {path}" for path, label in SYSTEM_LOGS.items() if os.path.exists(path)}}


def open_source(target: str) -> Source:
    """Open a system log by name, or any other target as a file."""
    if target in WINDOWS_LOGS and sys.platform == "win32":
        return WindowsLogTail(target)
    if target == JOURNAL:
        return JournalTail()
    path = Path(target)
    try:
        return LoginRecordTail(path) if path.name in ("wtmp", "btmp") else LogTail(path)
    except PermissionError:
        raise PermissionError(NO_ACCESS.format(name=path.name) if sys.platform != "win32" else f"Windows does not let SENTINEL read {path.name}.") from None


@dataclass
class PollResult:
    """What one check found."""

    events: int = 0
    alerts: list[Finding] = field(default_factory=list)  # findings not reported before


class Watch:
    """Stores the new events of one source and runs the rules over them."""

    def __init__(self, source: Source, service: DetectionService):
        self.source = source
        self._service = service
        self._db_path = service.db_path
        started = datetime.now(timezone.utc)
        self.label = f"{source.name} (live {started:%Y-%m-%d %H.%M.%S})"
        self._scope = f"live:{uuid.uuid4().hex}"
        self._detector = LogDetector(self._scope, service.sensitivity, service.rules())
        self._evidence_id: Optional[int] = None
        self._last_row = 0
        self._addresses: set[str] = set()
        self._reported: set[str] = set()
        self.event_count = 0

    def poll(self) -> PollResult:
        """Read, store, and check what is new."""
        events = self.source.read()
        if not events:
            return PollResult()
        now = datetime.now(timezone.utc).isoformat()
        with get_connection(self._db_path) as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
                if self._evidence_id is None:
                    self._evidence_id = insert_evidence(conn, EvidenceRecord(
                        file_path=self.label, file_hash=self._scope, file_size=0, import_time=now,
                        parser_name=self.source.parser.name, parser_version=self.source.parser.version,
                        record_count=0, status="live", diagnostics=[],
                    ))
                    record(conn, "Live recording started", self.label)
                insert_events(conn, self._evidence_id, events)
                conn.execute("UPDATE evidence SET record_count = record_count + ? WHERE id = ?", (len(events), self._evidence_id))
                conn.execute("COMMIT")
            except BaseException:
                conn.execute("ROLLBACK")
                raise
            rows = conn.execute(f"{EVENT_QUERY} ORDER BY id", (self._evidence_id, self._last_row)).fetchall()
            for row in rows:
                self._detector.add_row(row)
            self._last_row = rows[-1]["id"]
            self.event_count += len(rows)
            findings = self._detector.findings()
            seen = {ip for e in events for ip in (e.source_ip, e.destination_ip) if ip}
            if seen - self._addresses:
                self._addresses |= seen
                findings += self._service.check_log_addresses(conn, self._evidence_id, self._scope)
            conn.execute("BEGIN IMMEDIATE")
            for finding in findings:
                finding.source_file = self.label
                finding.related_evidence_ids = [str(self._evidence_id)]
                save_finding(conn, finding, now)
            conn.execute("COMMIT")
        alerts = [f for f in findings if f.finding_id not in self._reported]
        self._reported.update(f.finding_id for f in alerts)
        return PollResult(len(events), alerts)
