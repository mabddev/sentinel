"""Plain-text log parser.

A last-resort parser for unstructured text logs.  Each non-empty line becomes
a single event with the line text as the message.  IP addresses, usernames,
and timestamps are extracted heuristically where possible.
"""

from __future__ import annotations

from pathlib import Path
from typing import Optional

from sentinel.core.parser_registry import BaseParser, ParseResult
from sentinel.models.event import NormalizedEvent
from sentinel.modules.logs.parsers import extract_ips, parse_timestamp


class TextParser(BaseParser):
    name = "text"
    version = "1.0"
    supported_extensions = [".log", ".txt"]

    def detect(self, file_path: Path, peek: bytes) -> float:
        ext = file_path.suffix.lower()
        if ext in self.supported_extensions:
            return 0.5
        return 0.1  # low confidence fallback

    def parse(self, file_path: Path, cancel=None) -> ParseResult:
        events: list[NormalizedEvent] = []
        diagnostics: list[str] = []

        try:
            with file_path.open("r", encoding="utf-8", errors="replace") as f:
                for line_number, line in enumerate(f, start=1):
                    if cancel and cancel():
                        break
                    stripped = line.rstrip("\n\r")
                    if not stripped.strip():
                        continue
                    ips = extract_ips(stripped)
                    ts = parse_timestamp(stripped[:64])  # timestamp often at line start
                    events.append(
                        NormalizedEvent(
                            timestamp=ts,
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
                    )
        except OSError as exc:
            return ParseResult(
                parser_name=self.name,
                parser_version=self.version,
                format_detected="text",
                diagnostics=[f"Cannot read {file_path}: {exc}"],
            )

        return ParseResult(
            events=events,
            parser_name=self.name,
            parser_version=self.version,
            format_detected="text",
            diagnostics=diagnostics,
        )

