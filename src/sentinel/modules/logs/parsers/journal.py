"""Reads the systemd journal: exports made with ``journalctl -o json``, and journal files."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path
from typing import Any, Iterator, Optional

from sentinel.core.parser_registry import BaseParser, ParseResult
from sentinel.models.event import NormalizedEvent
from sentinel.modules.logs.parsers import epoch_timestamp
from sentinel.modules.logs.parsers.syslog_parser import message_fields

JOURNALCTL = ("journalctl", "--no-pager", "--output=json", "--quiet")


def _text(value: Any) -> Optional[str]:
    """Return a journal field as text; binary values are lists of byte numbers."""
    if isinstance(value, list):
        try:
            return bytes(value).decode("utf-8", "replace")
        except (TypeError, ValueError):
            return " ".join(map(str, value))  # the field was given several times
    return None if value is None else str(value)


def is_journal_entry(entry: Any) -> bool:
    return isinstance(entry, dict) and "__REALTIME_TIMESTAMP" in entry


def journal_event(entry: dict, file_path: Path, parser: BaseParser, line_number: Optional[int] = None) -> NormalizedEvent:
    """Convert one entry of the journal's JSON form."""
    message = _text(entry.get("MESSAGE")) or ""
    return NormalizedEvent(
        timestamp=epoch_timestamp(entry["__REALTIME_TIMESTAMP"]),
        platform="linux",
        source=_text(entry.get("SYSLOG_IDENTIFIER") or entry.get("_COMM") or entry.get("_TRANSPORT")),
        hostname=_text(entry.get("_HOSTNAME")),
        message=message,
        **message_fields(message),
        raw_event=entry,
        source_file=str(file_path),
        parser_name=parser.name,
        parser_version=parser.version,
        line_number=line_number,
        source_specific={
            name: _text(entry[key])
            for key, name in (("_SYSTEMD_UNIT", "unit"), ("_PID", "pid"), ("_UID", "uid"), ("_EXE", "exe"), ("PRIORITY", "priority"))
            if key in entry
        },
    )


class JournalFileParser(BaseParser):
    """Binary ``.journal`` files.  Without the fast reader, the ``journalctl`` command reads them."""

    name = "linux.journal"
    version = "1.0"
    supported_extensions = [".journal"]

    def detect(self, file_path: Path, peek: bytes) -> float:
        return 1.0 if peek.startswith(b"LPKSHHRH") else 0.0

    def iter_events(self, file_path: Path, result: ParseResult, cancel=None) -> Iterator[NormalizedEvent]:
        try:
            process = subprocess.Popen(
                [*JOURNALCTL, f"--file={file_path}"], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL
            )
        except OSError:
            raise ValueError(
                "Without the fast reader, journal files can only be opened on Linux. There, run: "
                f"journalctl --file {file_path.name} -o json > journal.json, and open journal.json here."
            ) from None
        try:
            for line in process.stdout:
                if cancel and cancel():
                    return
                try:
                    entry = json.loads(line)
                except ValueError:
                    result.note("An entry of the journal could not be read.")
                    continue
                if is_journal_entry(entry):
                    yield journal_event(entry, file_path, self)
            if process.wait():
                result.note("journalctl reported a problem; the journal may be damaged.")
        finally:
            process.stdout.close()
            if process.poll() is None:
                process.kill()
            process.wait()
