"""Windows Event Log (.evtx) files and exported event XML."""

from __future__ import annotations

import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Iterator, Optional

from sentinel.core.parser_registry import BaseParser, ParseResult
from sentinel.models.event import NormalizedEvent
from sentinel.modules.logs.parsers import parse_timestamp

try:
    from evtx import PyEvtxParser
except ImportError:  # no ready-made build for this system
    from sentinel.modules.logs.parsers.evtx_reader import PyEvtxParser

_NS = "{http://schemas.microsoft.com/win/2004/08/events/event}"


def _clean_ip(value: Optional[str]) -> Optional[str]:
    """Windows writes "-" when a logon has no network address."""
    value = (value or "").strip()
    return value[7:] if value.startswith("::ffff:") else (value if value not in ("", "-") else None)


def _event_fields(root: ET.Element) -> dict[str, str]:
    """Collect the details of an event, which Windows stores in two layouts."""
    fields: dict[str, str] = {}
    data = root.find(f"{_NS}EventData")
    if data is not None:
        for index, item in enumerate(data.findall(f"{_NS}Data"), start=1):
            fields[item.get("Name") or f"Data{index}"] = item.text or ""
    user_data = root.find(f"{_NS}UserData")
    if user_data is not None:
        for item in user_data.iter():
            if item.text and item.text.strip():
                fields[item.tag.rpartition("}")[2]] = item.text.strip()
    return fields


def element_to_event(root: ET.Element, file_path: Path, parser: BaseParser) -> Optional[NormalizedEvent]:
    """Convert one ``<Event>`` element."""
    system = root.find(f"{_NS}System")
    if system is None:
        return None
    fields = _event_fields(root)
    provider = system.find(f"{_NS}Provider")
    if provider is not None and provider.get("Name"):
        fields["Provider_Name"] = provider.get("Name", "")
    created = system.find(f"{_NS}TimeCreated")
    record_id = system.findtext(f"{_NS}EventRecordID") or ""
    return NormalizedEvent(
        timestamp=parse_timestamp(created.get("SystemTime") if created is not None else None),
        platform="windows",
        source=system.findtext(f"{_NS}Channel") or "windows",
        event_id=system.findtext(f"{_NS}EventID"),
        source_ip=_clean_ip(
            fields.get("IpAddress") or fields.get("SourceIp") or fields.get("SourceIpAddress") or fields.get("SourceAddress")
        ),
        destination_ip=_clean_ip(
            fields.get("DestinationIp") or fields.get("DestinationIpAddress") or fields.get("DestAddress")
            or fields.get("DestinationAddress")
        ),
        username=fields.get("TargetUserName") or fields.get("SubjectUserName") or fields.get("User"),
        hostname=system.findtext(f"{_NS}Computer"),
        message=fields.get("Message") or _summary(fields),
        raw_event={"xml": ET.tostring(root, encoding="unicode")},
        source_file=str(file_path),
        parser_name=parser.name,
        parser_version=parser.version,
        record_offset=int(record_id) if record_id.isdigit() else None,
        source_specific=fields,
    )


def _summary(fields: dict[str, str]) -> str:
    """Describe an event that has no message of its own."""
    shown = (f"{k}: {v}" for k, v in fields.items() if v and v != "-" and k not in ("Provider_Name", "RuleName"))
    return "; ".join(shown)[:2000]


class EvtxParser(BaseParser):
    name = "windows.evtx"
    version = "2.0"
    format_name = "evtx"
    supported_extensions = [".evtx"]
    magic_bytes = [b"ElfFile"]

    def detect(self, file_path: Path, peek: bytes) -> float:
        # Claimed even without the reader, so the user is told what is missing.
        return 1.0 if peek[:7] == b"ElfFile" else 0.0

    def iter_events(self, file_path: Path, result: ParseResult, cancel=None) -> Iterator[NormalizedEvent]:
        try:
            records = iter(PyEvtxParser(str(file_path)).records())
        except (OSError, RuntimeError) as exc:
            result.note(f"Cannot read {file_path}: {exc}")
            return
        while not (cancel and cancel()):
            try:
                record = next(records)
                if "error" in record:
                    result.note(f"Damaged record skipped: {record['error']}")
                    continue
                event = element_to_event(ET.fromstring(record["data"]), file_path, self)
            except StopIteration:
                return
            except (RuntimeError, OSError, ET.ParseError) as exc:
                result.note(f"Damaged record skipped: {exc}")
                continue
            if event is not None:
                yield event


class WindowsXmlParser(BaseParser):
    """Events exported from Event Viewer as XML."""

    name = "windows.eventxml"
    version = "2.0"
    supported_extensions = [".xml"]

    def detect(self, file_path: Path, peek: bytes) -> float:
        if peek.lstrip().startswith((b"<Events>", b"<Event ")):
            return 0.85
        if b"schemas.microsoft.com/win/2004/08/events/event" in peek:
            return 0.8
        return 0.0

    def iter_events(self, file_path: Path, result: ParseResult, cancel=None) -> Iterator[NormalizedEvent]:
        try:
            root: Optional[ET.Element] = None
            for step, element in ET.iterparse(str(file_path), events=("start", "end")):
                if root is None:
                    root = element
                if step == "start" or element.tag != f"{_NS}Event":
                    continue
                if cancel and cancel():
                    return
                event = element_to_event(element, file_path, self)
                if event is not None:
                    yield event
                if element is not root:
                    root.clear()  # forget events that are already converted
        except ET.ParseError as exc:
            result.note(f"Invalid XML in {file_path}: {exc}")
        except OSError as exc:
            result.note(f"Cannot read {file_path}: {exc}")
