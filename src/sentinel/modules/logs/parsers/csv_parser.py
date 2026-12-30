"""CSV log parser.

Handles delimited text exports (CSV, TSV, etc.) with a header row.  Columns
are mapped to normalized event fields by name (case-insensitive).  Unmapped
columns are preserved in ``source_specific``.
"""

from __future__ import annotations

import csv
import re
from pathlib import Path
from typing import Iterator, Optional

from sentinel.core.parser_registry import BaseParser, ParseResult
from sentinel.models.event import NormalizedEvent
from sentinel.modules.logs.parsers import extract_ips, find_timestamp, open_log, parse_timestamp


# Mapping from common CSV header names to normalized event fields.
_FIELD_MAP = {
    "timestamp": "timestamp",
    "time": "timestamp",
    "@timestamp": "timestamp",
    "date": "timestamp",
    "platform": "platform",
    "source": "source",
    "logsource": "source",
    "event_type": "event_type",
    "type": "event_type",
    "eventid": "event_id",
    "event_id": "event_id",
    "severity": "severity",
    "level": "severity",
    "src_ip": "source_ip",
    "source_ip": "source_ip",
    "dst_ip": "destination_ip",
    "destination_ip": "destination_ip",
    "username": "username",
    "user": "username",
    "hostname": "hostname",
    "host": "hostname",
    "message": "message",
    "msg": "message",
}


def _dialect(sample: str):
    try:
        return csv.Sniffer().sniff(sample, delimiters=",\t|;")
    except csv.Error:
        return csv.excel


def _looks_like_table(text: str) -> bool:
    """Tell a table with column names from a log that happens to contain commas."""
    lines = text.splitlines()[:6]
    if len(lines) > 2:
        lines.pop()  # may be cut off
    if len(lines) < 2 or find_timestamp(lines[0]) or extract_ips(lines[0]):
        return False
    rows = list(csv.reader(lines, delimiter="\t" if "\t" in lines[0] else ","))
    names = [name.strip() for name in rows[0]]
    return len(names) > 1 and all(re.fullmatch(r"[A-Za-z_@][\w @./-]*", n) for n in names) and all(len(r) == len(names) for r in rows)


class CsvParser(BaseParser):
    name = "csv"
    version = "1.0"
    supported_extensions = [".csv", ".tsv"]

    def detect(self, file_path: Path, peek: bytes) -> float:
        ext = file_path.suffix.lower()
        if ext in self.supported_extensions:
            return 0.7
        return 0.4 if _looks_like_table(peek.decode("utf-8", errors="replace")) else 0.0

    def iter_events(self, file_path: Path, result: ParseResult, cancel=None) -> Iterator[NormalizedEvent]:
        try:
            with open_log(file_path, newline="") as f:
                dialect = _dialect(f.read(8192))
                f.seek(0)
                # NUL characters make the csv module stop with an error.
                reader = csv.DictReader((line.replace("\0", "") for line in f), dialect=dialect)
                for i, row in enumerate(reader, start=1):
                    if cancel and cancel():
                        return
                    yield self._row_to_event(row, file_path, line_number=i + 1)
        except (OSError, csv.Error) as exc:
            result.note(f"Cannot read {file_path}: {exc}")

    def parse_line(self, line: str, file_path: Path, line_number: int) -> Optional[NormalizedEvent]:
        """Read one new row, with the column names from the start of the file."""
        with open_log(file_path, newline="") as f:
            dialect = _dialect(f.read(8192))
            f.seek(0)
            names = next(csv.reader(f, dialect=dialect), [])
        values = next(csv.reader([line.replace("\0", "")], dialect=dialect), [])
        return self._row_to_event(dict(zip(names, values)), file_path, line_number=line_number) if values != names else None

    def _row_to_event(self, row: dict, file_path: Path, **kwargs) -> NormalizedEvent:
        mapped: dict[str, str] = {}
        source_specific: dict = {}
        for key, value in row.items():
            if key is None:
                continue
            norm_key = _FIELD_MAP.get(key.strip().lower())
            if norm_key:
                mapped[norm_key] = value
            else:
                source_specific[key.strip()] = value

        return NormalizedEvent(
            timestamp=parse_timestamp(mapped.get("timestamp")),
            platform=mapped.get("platform"),
            source=mapped.get("source"),
            event_type=mapped.get("event_type"),
            event_id=mapped.get("event_id"),
            severity=mapped.get("severity"),
            source_ip=mapped.get("source_ip"),
            destination_ip=mapped.get("destination_ip"),
            username=mapped.get("username"),
            hostname=mapped.get("hostname"),
            message=mapped.get("message"),
            raw_event=row,
            source_file=str(file_path),
            parser_name=self.name,
            parser_version=self.version,
            line_number=kwargs.get("line_number"),
            source_specific=source_specific,
        )

