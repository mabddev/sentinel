"""Windows Event Log (.evtx) and Windows event XML parser.

Uses :mod:`python_evtx` when available; otherwise reports the optional
dependency as missing and produces an empty result with a diagnostic.
Per the specification, missing optional tools must not prevent SENTINEL
from starting or parsing other formats.
"""

from __future__ import annotations

import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Optional

from sentinel.core.logging import get_logger
from sentinel.core.parser_registry import BaseParser, ParseResult
from sentinel.models.event import NormalizedEvent
from sentinel.modules.logs.parsers import parse_timestamp

log = get_logger(__name__)

_NS = {
    "e": "http://schemas.microsoft.com/win/2004/08/events/event",
}


def _clean_ip(value: Optional[str]) -> Optional[str]:
    """Windows writes "-" when a logon has no network address."""
    value = (value or "").strip()
    return value[7:] if value.startswith("::ffff:") else (value if value not in ("", "-") else None)


class EvtxParser(BaseParser):
    name = "windows.evtx"
    version = "1.0"
    supported_extensions = [".evtx", ".evtx"]
    # EVTX file magic: "ElfFile"
    magic_bytes = [b"ElfFile"]

    def __init__(self):
        self._evtx_available = self._check_evtx()

    @staticmethod
    def _check_evtx() -> bool:
        try:
            import Evtx.Evtx as _  # noqa: F401
            import Evtx.Views as _  # noqa: F401
            return True
        except ImportError:
            return False

    def detect(self, file_path: Path, peek: bytes) -> float:
        if not self._evtx_available:
            return 0.0
        if peek[:7] == b"ElfFile":
            return 1.0
        ext = file_path.suffix.lower()
        if ext == ".evtx":
            return 0.7
        return 0.0

    def parse(self, file_path: Path, cancel=None) -> ParseResult:
        if not self._evtx_available:
            return ParseResult(
                parser_name=self.name,
                parser_version=self.version,
                format_detected="evtx",
                diagnostics=[
                    "python-evtx is not installed; .evtx parsing unavailable. "
                    "Install it to parse Windows Event Log files."
                ],
            )
        events: list[NormalizedEvent] = []
        diagnostics: list[str] = []

        try:
            from Evtx.Evtx import Evtx
            from Evtx.Views import EvtxEventViews
        except ImportError as exc:  # pragma: no cover - checked in detect
            return ParseResult(
                parser_name=self.name,
                parser_version=self.version,
                format_detected="evtx",
                diagnostics=[f"python-evtx import failed: {exc}"],
            )

        try:
            with Evtx(str(file_path)) as evtx:
                for view in EvtxEventViews(evtx):
                    if cancel and cancel():
                        break
                    try:
                        xml = view.xml()
                        event = self._xml_to_event(xml, file_path)
                        if event is not None:
                            events.append(event)
                    except Exception as exc:  # pragma: no cover - defensive
                        diagnostics.append(f"Record parse error: {exc}")
        except OSError as exc:
            return ParseResult(
                parser_name=self.name,
                parser_version=self.version,
                format_detected="evtx",
                diagnostics=[f"Cannot read {file_path}: {exc}"],
            )
        except Exception as exc:  # pragma: no cover - defensive
            log.exception("EVTX parse failed for %s", file_path)
            diagnostics.append(f"EVTX parse error: {exc}")

        return ParseResult(
            events=events,
            parser_name=self.name,
            parser_version=self.version,
            format_detected="evtx",
            diagnostics=diagnostics,
        )

    def _xml_to_event(self, xml: str, file_path: Path) -> Optional[NormalizedEvent]:
        try:
            root = ET.fromstring(xml)
        except ET.ParseError as exc:
            log.debug("Invalid event XML: %s", exc)
            return None

        system = root.find("e:System", _NS)
        if system is None:
            return None

        def find_text(tag: str) -> Optional[str]:
            el = system.find(f"e:{tag}", _NS)
            return el.text if el is not None else None

        event_id = find_text("EventID")
        time_created = system.find("e:TimeCreated", _NS)
        timestamp = time_created.get("SystemTime") if time_created is not None else None
        computer = system.find("e:Computer", _NS)
        hostname = computer.text if computer is not None else None

        # Security event details are in EventData.
        event_data = root.find("e:EventData", _NS)
        data_fields: dict[str, str] = {}
        if event_data is not None:
            for data in event_data.findall("e:Data", _NS):
                name = data.get("Name")
                if name:
                    data_fields[name] = data.text or ""

        raw_event = {"xml": xml, "data": data_fields}

        return NormalizedEvent(
            timestamp=parse_timestamp(timestamp),
            platform="windows",
            source=find_text("Channel") or "windows",
            event_type=None,
            event_id=event_id,
            severity=None,
            source_ip=_clean_ip(data_fields.get("IpAddress")) or data_fields.get("SourceIp") or data_fields.get("SourceIpAddress") or data_fields.get("SourceAddress"),
            destination_ip=data_fields.get("DestinationIp") or data_fields.get("DestinationIpAddress") or data_fields.get("DestinationAddress"),
            username=data_fields.get("TargetUserName") or data_fields.get("SubjectUserName"),
            hostname=hostname,
            message=data_fields.get("Message") or "",
            raw_event=raw_event,
            source_file=str(file_path),
            parser_name=self.name,
            parser_version=self.version,
            source_specific=data_fields,
        )


class WindowsXmlParser(BaseParser):
    """Parser for exported Windows event XML files (.evtx exported to XML)."""

    name = "windows.eventxml"
    version = "1.0"
    supported_extensions = [".xml"]

    def detect(self, file_path: Path, peek: bytes) -> float:
        stripped = peek.lstrip()
        if stripped.startswith(b"<Events>") or stripped.startswith(b"<Event "):
            return 0.85
        # Look for Windows event schema namespace.
        if b"schemas.microsoft.com/win/2004/08/events/event" in peek:
            return 0.8
        return 0.0

    def parse(self, file_path: Path, cancel=None) -> ParseResult:
        events: list[NormalizedEvent] = []
        diagnostics: list[str] = []

        try:
            tree = ET.parse(str(file_path))
        except ET.ParseError as exc:
            return ParseResult(
                parser_name=self.name,
                parser_version=self.version,
                format_detected="windows.eventxml",
                diagnostics=[f"Invalid XML in {file_path}: {exc}"],
            )
        except OSError as exc:
            return ParseResult(
                parser_name=self.name,
                parser_version=self.version,
                format_detected="windows.eventxml",
                diagnostics=[f"Cannot read {file_path}: {exc}"],
            )

        root = tree.getroot()
        # Wrapper <Events> contains multiple <Event> elements.
        event_elems = root.findall("e:Event", _NS) if root.tag == f"{{{_NS['e']}}}Events" else [root]
        if not event_elems:
            event_elems = [root]

        for elem in event_elems:
            if cancel and cancel():
                break
            xml = ET.tostring(elem, encoding="unicode")
            parser = EvtxParser()
            event = parser._xml_to_event(xml, file_path)
            if event is not None:
                events.append(event)

        return ParseResult(
            events=events,
            parser_name=self.name,
            parser_version=self.version,
            format_detected="windows.eventxml",
            diagnostics=diagnostics,
        )

