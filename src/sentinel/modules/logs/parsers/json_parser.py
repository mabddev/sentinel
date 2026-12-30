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
from typing import Any, Iterator, Optional, TextIO

from sentinel.core.parser_registry import BaseParser, ParseResult, detect_json
from sentinel.models.event import NormalizedEvent
from sentinel.modules.logs.parsers import open_log, parse_timestamp
from sentinel.modules.logs.parsers.journal import is_journal_entry, journal_event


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
    "remote_addr": "source_ip",
    "remote_ip": "source_ip",
    "client_ip": "source_ip",
    "clientip": "source_ip",
    "ts": "timestamp",
    "log": "message",
    "dst_ip": "destination_ip",
    "dest_ip": "destination_ip",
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


CHUNK_CHARS = 1 << 20
MAX_DOCUMENT_BYTES = 64 << 20


def _loads(text: str) -> Any:
    """Decode JSON, or return None if it is invalid."""
    try:
        return json.loads(text)
    except (ValueError, RecursionError):
        return None


class JsonParser(BaseParser):
    name = "json"
    version = "1.0"
    supported_extensions = [".json", ".jsonl", ".ndjson"]

    def detect(self, file_path: Path, peek: bytes) -> float:
        if detect_json(peek):
            return 0.9
        ext = file_path.suffix.lower()
        if ext in self.supported_extensions:
            return 0.6
        return 0.0

    def iter_events(self, file_path: Path, result: ParseResult, cancel=None) -> Iterator[NormalizedEvent]:
        try:
            with open_log(file_path) as f:
                first = f.readline()
                while first and not first.strip():
                    first = f.readline()
                f.seek(0)
                if first.lstrip().startswith("["):
                    yield from self._read_array(f, file_path, result, cancel)
                elif _loads(first) is None and (document := self._read_document(f, file_path)) is not None:
                    yield self._obj_to_event(document, file_path)  # one pretty-printed object
                else:
                    f.seek(0)
                    yield from self._read_lines(f, file_path, result, cancel)
        except OSError as exc:
            result.note(f"Cannot read {file_path}: {exc}")

    @staticmethod
    def _read_document(f: TextIO, file_path: Path) -> Optional[dict]:
        document = _loads(f.read()) if file_path.stat().st_size <= MAX_DOCUMENT_BYTES else None
        return document if isinstance(document, dict) else None

    def _read_lines(self, f: TextIO, file_path: Path, result: ParseResult, cancel) -> Iterator[NormalizedEvent]:
        result.format_detected = "jsonl"
        for number, line in enumerate(f, start=1):
            if cancel and cancel():
                return
            if not line.strip():
                continue
            try:
                value = json.loads(line)
            except ValueError as exc:
                result.note(f"Line {number}: invalid JSON ({exc})")
                continue
            if isinstance(value, dict):
                yield self._obj_to_event(value, file_path, line_number=number)
            else:
                result.note(f"Line {number}: JSON value is not an object, skipped")

    def _read_array(self, f: TextIO, file_path: Path, result: ParseResult, cancel) -> Iterator[NormalizedEvent]:
        """Read a JSON array piece by piece instead of loading all of it."""
        decoder = json.JSONDecoder()
        buffer = f.read(CHUNK_CHARS).lstrip()[1:]
        number = 0
        while not (cancel and cancel()):
            buffer = buffer.lstrip().removeprefix(",").lstrip()
            if buffer.startswith("]"):
                return
            try:
                if not buffer:
                    raise ValueError("the array is not closed")
                value, end = decoder.raw_decode(buffer)
            except ValueError as exc:
                # The item may continue in the next piece; double it to stay fast.
                more = f.read(max(CHUNK_CHARS, len(buffer))) if len(buffer) <= MAX_DOCUMENT_BYTES else ""
                if not more:
                    result.note(f"Item {number + 1}: invalid JSON ({exc}); stopped reading")
                    return
                buffer += more
                continue
            buffer = buffer[end:]
            number += 1
            if isinstance(value, dict):
                yield self._obj_to_event(value, file_path, record_offset=number)
            else:
                result.note(f"Item {number}: not a JSON object, skipped")

    def parse_line(self, line: str, file_path: Path, line_number: int) -> Optional[NormalizedEvent]:
        value = _loads(line)
        return self._obj_to_event(value, file_path, line_number=line_number) if isinstance(value, dict) else None

    def _obj_to_event(self, obj: dict, file_path: Path, **kwargs) -> NormalizedEvent:
        if is_journal_entry(obj):
            return journal_event(obj, file_path, self, kwargs.get("line_number"))
        mapped: dict[str, str] = {}
        source_specific: dict = {}
        for key, value in obj.items():
            norm_key = _FIELD_MAP.get(key.lower())
            if norm_key:
                mapped[norm_key] = value
            else:
                source_specific[key] = value

        alert = obj.get("alert")  # Suricata's eve.json
        if isinstance(alert, dict) and alert.get("signature"):
            mapped.setdefault("source", "suricata")
            mapped.setdefault("message", str(alert["signature"]))

        for key in ("platform", "source", "event_type", "severity", "source_ip", "destination_ip", "username", "hostname", "message"):
            if mapped.get(key) is not None and not isinstance(mapped[key], str):
                mapped[key] = json.dumps(mapped[key], default=str)  # the database stores text

        return NormalizedEvent(
            timestamp=parse_timestamp(str(mapped["timestamp"])) if mapped.get("timestamp") is not None else None,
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

