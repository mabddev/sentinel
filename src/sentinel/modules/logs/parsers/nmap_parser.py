"""Reads the results of an Nmap scan saved with ``nmap -oX result.xml``."""

from __future__ import annotations

import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Iterator, Optional

from sentinel.core.parser_registry import BaseParser, ParseResult
from sentinel.models.event import NormalizedEvent
from sentinel.modules.detection.common import iso


class NmapParser(BaseParser):
    """Turns every open port into one event."""

    name = "nmap"
    version = "1.0"
    supported_extensions = [".xml"]

    def detect(self, file_path: Path, peek: bytes) -> float:
        return 0.95 if b"<nmaprun" in peek else 0.0

    def iter_events(self, file_path: Path, result: ParseResult, cancel=None) -> Iterator[NormalizedEvent]:
        root: Optional[ET.Element] = None
        number = 0
        try:
            for step, element in ET.iterparse(str(file_path), events=("start", "end")):
                if root is None:
                    root = element
                if step == "start" or element.tag != "host":
                    continue
                if cancel and cancel():
                    return
                for event in self._open_ports(element, file_path):
                    number += 1
                    event.record_offset = number
                    yield event
                root.clear()  # forget hosts that are already converted
        except ET.ParseError as exc:
            result.note(f"Invalid XML in {file_path}: {exc}")
        except OSError as exc:
            result.note(f"Cannot read {file_path}: {exc}")

    def _open_ports(self, host: ET.Element, file_path: Path) -> Iterator[NormalizedEvent]:
        addresses = {a.get("addrtype"): a.get("addr") for a in host.findall("address")}
        address = addresses.get("ipv4") or addresses.get("ipv6")
        name = host.find("hostnames/hostname")
        seconds = host.get("endtime") or host.get("starttime") or ""
        for port in host.findall("ports/port"):
            state = port.find("state")
            if state is None or state.get("state") != "open":
                continue
            service = port.find("service")
            known = dict(service.attrib) if service is not None else {}
            program = " ".join(known[k] for k in ("product", "version") if known.get(k))
            fields = {
                "port": port.get("portid"), "protocol": port.get("protocol"), "service": known.get("name"), "program": program or None,
            }
            described = " ".join(filter(None, (known.get("name"), f"({program})" if program else "")))
            yield NormalizedEvent(
                timestamp=iso(float(seconds)) if seconds.isdigit() else None,
                source="nmap",
                event_type="open_port",
                destination_ip=address,
                hostname=(name.get("name") if name is not None else None) or address,
                message=f"Open port {fields['port']}/{fields['protocol']} on {address}: {described or 'unknown service'}",
                raw_event=fields,
                source_file=str(file_path),
                parser_name=self.name,
                parser_version=self.version,
                source_specific=fields,
            )
