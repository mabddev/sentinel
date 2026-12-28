"""CSV log parser.

Handles delimited text exports (CSV, TSV, etc.) with a header row.  Columns
are mapped to normalized event fields by name (case-insensitive).  Unmapped
columns are preserved in ``source_specific``.
"""

from __future__ import annotations

import csv
from pathlib import Path
from typing import Optional

from sentinel.core.parser_registry import BaseParser, ParseResult
from sentinel.models.event import NormalizedEvent
from sentinel.modules.logs.parsers import parse_timestamp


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
    "eventid": "event_id",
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


class CsvParser(BaseParser):
    name = "csv"
    version = "1.0"
    supported_extensions = [".csv", ".tsv"]

    def detect(self, file_path: Path, peek: bytes) -> float:
        ext = file_path.suffix.lower()
        if ext in self.supported_extensions:
            return 0.7
        # Heuristic: peek looks like comma/tab separated text with a header.
        try:
            text = peek.decode("utf-8", errors="replace")
        except Exception:
            return 0.0
        first_line = text.splitlines()[0] if text.splitlines() else ""
        if "," in first_line or "\t" in first_line:
            return 0.4
        return 0.0

    def parse(self, file_path: Path, cancel=None) -> ParseResult:
        events: list[NormalizedEvent] = []
        diagnostics: list[str] = []

        # Detect delimiter.
        try:
            with file_path.open("r", encoding="utf-8", errors="replace", newline="") as f:
                sample = f.read(8192)
                f.seek(0)
                sniffer = csv.Sniffer()
                try:
                    dialect = sniffer.sniff(sample, delimiters=",\t|;")
                except csv.Error:
                    dialect = csv.excel
                reader = csv.DictReader(f, dialect=dialect)
                fieldnames = reader.fieldnames or []
                for i, row in enumerate(reader, start=1):
                    if cancel and cancel():
                        break
                    try:
                        events.append(self._row_to_event(row, file_path, line_number=i + 1))
                    except Exception as exc:  # pragma: no cover - defensive
                        diagnostics.append(f"Row {i}: parse error ({exc})")
        except OSError as exc:
            return ParseResult(
                parser_name=self.name,
                parser_version=self.version,
                format_detected="csv",
                diagnostics=[f"Cannot read {file_path}: {exc}"],
            )
        except Exception as exc:  # pragma: no cover - defensive
            diagnostics.append(f"Unexpected error: {exc}")

        return ParseResult(
            events=events,
            parser_name=self.name,
            parser_version=self.version,
            format_detected="csv",
            diagnostics=diagnostics,
        )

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

