"""JSON and JSONL log parser.

Handles:
- A single JSON array of event objects.
- JSONL (one JSON object per line).
- Pretty-printed JSON objects.

Each JSON object is converted to a :class:`~sentinel.models.event.NormalizedEvent`
using a flexible field mapping.  Unmapped fields are preserved in
``source_specific`` and ``raw_event``.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Optional

from sentinel.core.parser_registry import BaseParser, ParseResult, detect_json
from sentinel.models.event import NormalizedEvent
from sentinel.modules.logs.parsers import parse_timestamp


# Mapping from common JSON keys to normalized event fields.
_FIELD_MAP = {
    "timestamp": "timestamp",
    "time": "timestamp",
    "@timestamp": "timestamp",
    "platform": "platform",
    "source": "source",
    "log_source": "source",
    "event_type": "event_type",
    "type": "event_type",
    "eventid": "event_id",
    "event_id": "event_id",
    "eventID": "event_id",
    "severity": "severity",
    "level": "severity",
    "src_ip": "source_ip",
    "source_ip": "source_ip",
    "srcaddress": "source_ip",
    "dst_ip": "destination_ip",
    "destination_ip": "destination_ip",
    "destaddress": "destination_ip",
    "username": "username",
    "user": "username",
    "hostname": "hostname",
    "host": "hostname",
    "message": "message",
    "msg": "message",
    "description": "message",
}


class JsonParser(BaseParser):
    name = "json"
    version = "1.0"
    supported_extensions = [".json", ".jsonl"]

    def detect(self, file_path: Path, peek: bytes) -> float:
        if detect_json(peek):
            return 0.9
        ext = file_path.suffix.lower()
        if ext in self.supported_extensions:
            return 0.6
        return 0.0

    def parse(self, file_path: Path, cancel=None) -> ParseResult:
        events: list[NormalizedEvent] = []
        diagnostics: list[str] = []

        try:
            text = file_path.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            return ParseResult(
                parser_name=self.name,
                parser_version=self.version,
                format_detected="json",
                diagnostics=[f"Cannot read {file_path}: {exc}"],
            )

        # Try a single JSON document first (handles arrays and objects),
        # then fall back to JSONL (one object per line) for line-oriented files.
        events: list[NormalizedEvent] = []
        diagnostics: list[str] = []

        try:
            doc = json.loads(text)
        except (json.JSONDecodeError, ValueError):
            doc = None

        if doc is not None:
            if isinstance(doc, list):
                for i, obj in enumerate(doc, start=1):
                    if cancel and cancel():
                        break
                    if not isinstance(obj, dict):
                        diagnostics.append(f"Item {i}: not a JSON object, skipped")
                        continue
                    events.append(self._obj_to_event(obj, file_path, record_offset=i))
            elif isinstance(doc, dict):
                events.append(self._obj_to_event(doc, file_path))
            else:
                diagnostics.append("JSON document is neither an object nor an array")
            return ParseResult(
                events=events,
                parser_name=self.name,
                parser_version=self.version,
                format_detected="json",
                diagnostics=diagnostics,
            )

        # Fall back to JSONL: parse line by line, skipping invalid lines.
        lines = [ln for ln in text.splitlines() if ln.strip()]
        for i, line in enumerate(lines, start=1):
            if cancel and cancel():
                break
            try:
                obj = json.loads(line)
            except (json.JSONDecodeError, ValueError) as exc:
                diagnostics.append(f"Line {i}: invalid JSON ({exc})")
                continue
            if not isinstance(obj, dict):
                diagnostics.append(f"Line {i}: JSON value is not an object, skipped")
                continue
            events.append(self._obj_to_event(obj, file_path, line_number=i))

        return ParseResult(
            events=events,
            parser_name=self.name,
            parser_version=self.version,
            format_detected="jsonl",
            diagnostics=diagnostics,
        )

    def _obj_to_event(self, obj: dict, file_path: Path, **kwargs) -> NormalizedEvent:
        mapped: dict[str, str] = {}
        source_specific: dict = {}
        for key, value in obj.items():
            norm_key = _FIELD_MAP.get(key.lower())
            if norm_key:
                mapped[norm_key] = value
            else:
                source_specific[key] = value

        return NormalizedEvent(
            timestamp=parse_timestamp(mapped.get("timestamp")),
            platform=mapped.get("platform"),
            source=mapped.get("source"),
            event_type=mapped.get("event_type"),
            event_id=str(mapped.get("event_id")) if mapped.get("event_id") is not None else None,
            severity=mapped.get("severity"),
            source_ip=mapped.get("source_ip"),
            destination_ip=mapped.get("destination_ip"),
            username=mapped.get("username"),
            hostname=mapped.get("hostname"),
            message=mapped.get("message"),
            raw_event=obj,
            source_file=str(file_path),
            parser_name=self.name,
            parser_version=self.version,
            record_offset=kwargs.get("record_offset"),
            line_number=kwargs.get("line_number"),
            source_specific=source_specific,
        )

