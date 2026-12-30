"""Reads the snapshots of a computer that SENTINEL makes."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Iterator

from sentinel.core.parser_registry import BaseParser, ParseResult
from sentinel.models.event import NormalizedEvent

SOURCE = "computer snapshot"
_LABELS = {
    "program": "Running program", "autostart": "Starts by itself", "connection": "Connection", "listening": "Waits for connections", "account": "Account",
    "protection": "Setting", "key": "SSH key", "preload": "Library loaded into every program", "webfile": "Website file", "file": "File",
}


def _message(item: dict) -> str:
    where = item.get("path") or item.get("where") or ""
    text = f"{_LABELS.get(item['kind'], item['kind'])}: {item.get('name') or 'unnamed'}"
    if item["kind"] == "connection":
        return f"{text} to {item.get('remote')} port {item.get('remote_port')}"
    if item["kind"] == "listening":
        return f"{text} on {item.get('address')} port {item.get('port')}"
    if item["kind"] == "account":
        return f"{text}{' (administrator)' if item.get('admin') else ''}"
    if item["kind"] == "file":
        return f"{text} | {item.get('found')} | {where}"
    return " | ".join(x for x in (text, where, item.get("command") or "") if x)


class SnapshotParser(BaseParser):
    name = "sentinel.snapshot"
    version = "1.0"
    supported_extensions = [".json"]

    def detect(self, file_path: Path, peek: bytes) -> float:
        return 1.0 if peek.lstrip()[:60].startswith(b'{"format": "sentinel-snapshot-') else 0.0

    def iter_events(self, file_path: Path, result: ParseResult, cancel=None) -> Iterator[NormalizedEvent]:
        data = json.loads(file_path.read_text(encoding="utf-8"))
        result.diagnostics.extend(str(n) for n in data.get("notes") or [])
        for number, item in enumerate(data.get("items") or [], 1):
            if not isinstance(item, dict) or "kind" not in item:
                continue
            yield NormalizedEvent(
                timestamp=data.get("taken"), platform=data.get("system"), source=SOURCE, event_type=item["kind"], hostname=data.get("computer"),
                username=item.get("user") or (item.get("name") if item["kind"] == "account" else None), destination_ip=item.get("remote") or None,
                message=_message(item), raw_event=item, source_file=str(file_path), parser_name=self.name, parser_version=self.version,
                line_number=number, source_specific=item,
            )
