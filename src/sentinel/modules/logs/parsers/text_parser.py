"""Plain-text log parser.

A last-resort parser for unstructured text logs.  Each non-empty line becomes
a single event with the line text as the message.  IP addresses, usernames,
and timestamps are extracted heuristically where possible.
"""

from __future__ import annotations

from pathlib import Path
from typing import Iterator, Optional

from sentinel.core.parser_registry import BaseParser, ParseResult
from sentinel.models.event import NormalizedEvent
from sentinel.modules.logs.parsers import extract_ips, find_timestamp, open_log


class TextParser(BaseParser):
    name = "text"
    version = "1.0"
    supported_extensions = [".log", ".txt"]

    def detect(self, file_path: Path, peek: bytes) -> float:
        ext = file_path.suffix.lower()
        if ext in self.supported_extensions:
            return 0.5
        return 0.0 if b"\0" in peek else 0.1  # last choice for text without a known ending

    def iter_events(self, file_path: Path, result: ParseResult, cancel=None) -> Iterator[NormalizedEvent]:
        try:
            with open_log(file_path) as f:
                for line_number, line in enumerate(f, start=1):
                    if cancel and cancel():
                        return
                    event = self.parse_line(line, file_path, line_number)
                    if event is not None:
                        yield event
        except (OSError, EOFError) as exc:
            result.note(f"Cannot read {file_path}: {exc}")

    def parse_line(self, line: str, file_path: Path, line_number: int) -> Optional[NormalizedEvent]:
        stripped = line.rstrip("\n\r")
        if not stripped.strip():
            return None
        ips = extract_ips(stripped)
        return NormalizedEvent(
            timestamp=find_timestamp(stripped),
            message=stripped,
            source_ip=ips[0] if ips else None,
            destination_ip=ips[1] if len(ips) > 1 else None,
            raw_event={"line": stripped},
            source_file=str(file_path),
            parser_name=self.name,
            parser_version=self.version,
            line_number=line_number,
            source_specific={"raw_line": stripped},
        )
