"""PCAP / PCAPNG capture parser for SENTINEL.

A streaming parser that reads capture files incrementally without loading
the entire file into memory.  Uses only the Python standard library.
"""

from __future__ import annotations

import ipaddress
import re
import socket
import struct
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import BinaryIO, Callable, Iterator, Optional, Tuple

from sentinel.core.logging import get_logger

log = get_logger(__name__)

# Link-layer types (pcap linktype values)
LINKTYPE_ETHERNET = 1
LINKTYPE_NULL = 0  # BSD loopback
LINKTYPE_LINUX_SLL = 113  # Linux 'any' interface
# Every other link type is read as raw IP.

# IP protocol numbers
PROTO_ICMP = 1
PROTO_TCP = 6
PROTO_UDP = 17
PROTO_ICMPV6 = 58

# Ethernet ethertypes
ETHERTYPE_IPV4 = 0x0800
ETHERTYPE_IPV6 = 0x86DD
ETHERTYPE_ARP = 0x0806

MAX_FRAME_BYTES = 16 * 1024 * 1024
MAX_RECORDS = 200_000  # conversations, DNS queries, and web requests kept

_PROTOCOLS = {PROTO_ICMP: "icmp", PROTO_TCP: "tcp", PROTO_UDP: "udp", PROTO_ICMPV6: "icmpv6"}
_DNS_TYPES = {
    1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 10: "NULL", 12: "PTR", 15: "MX", 16: "TXT",
    28: "AAAA", 33: "SRV", 64: "SVCB", 65: "HTTPS", 255: "ANY",
}
_HTTP_METHODS = {b"GET", b"POST", b"PUT", b"HEAD", b"DELETE", b"OPTIONS", b"PATCH", b"CONNECT", b"TRACE"}
_CLEARTEXT_LOGINS = {21: "FTP", 25: "SMTP", 110: "POP3", 143: "IMAP", 587: "SMTP"}
_LOGIN_RE = re.compile(rb"^(?:PASS |AUTH (?:PLAIN|LOGIN)|\S+ LOGIN )", re.IGNORECASE)

# (epoch seconds, link type, captured bytes, original length)
Frame = Tuple[float, int, bytes, int]


@dataclass
class PacketInfo:
    """Summary of a single packet extracted from a capture."""

    timestamp: Optional[str] = None  # ISO 8601 UTC
    src_ip: Optional[str] = None
    dst_ip: Optional[str] = None
    src_port: Optional[int] = None
    dst_port: Optional[int] = None
    protocol: Optional[str] = None  # "tcp", "udp", "icmp", "ip", etc.
    length: int = 0
    dns_query: Optional[str] = None  # DNS query name if this is a DNS query
    dns_type: Optional[str] = None
    epoch: float = 0.0  # seconds since 1970, for interval calculations
    tcp_flags: Optional[int] = None
    payload_length: int = 0
    http_method: Optional[str] = None
    http_host: Optional[str] = None
    http_uri: Optional[str] = None
    http_user_agent: Optional[str] = None
    tls_sni: Optional[str] = None
    cleartext_auth: Optional[str] = None  # kind of login seen; never the credentials


@dataclass
class PcapParseResult:
    """Outcome of parsing a capture file."""

    packets: list[PacketInfo] = field(default_factory=list)
    conversations: dict[str, dict] = field(default_factory=dict)
    dns_queries: list[dict] = field(default_factory=list)
    http_requests: list[dict] = field(default_factory=list)  # HTTP requests and TLS server names
    arp_bindings: dict[str, set] = field(default_factory=dict)  # IP -> MAC addresses claiming it
    capture_start: Optional[str] = None
    capture_end: Optional[str] = None
    packet_count: int = 0
    format_detected: str = ""
    diagnostics: list[str] = field(default_factory=list)

    addresses: set[str] = field(default_factory=set)
    protocol_counts: dict[str, int] = field(default_factory=dict)

    @property
    def unique_ips(self) -> list[str]:
        return sorted(self.addresses)

    @property
    def unique_domains(self) -> list[str]:
        return sorted({d["query_name"] for d in self.dns_queries if d.get("query_name")})


class PcapParser:
    """Streaming PCAP and PCAPNG parser using only the standard library.

    Extracts conversations, DNS, HTTP requests, TLS server names, and ARP
    bindings.  Payload bytes are inspected but never stored.
    """

    name = "pcap"
    version = "2.0"
    supported_extensions = [".pcap", ".pcapng", ".cap"]
    # PCAP magic numbers (microsecond and nanosecond, both byte orders) and PCAPNG.
    _PCAP_MAGIC = {
        b"\xd4\xc3\xb2\xa1": ("<", 1e-6),
        b"\xa1\xb2\xc3\xd4": (">", 1e-6),
        b"\x4d\x3c\xb2\xa1": ("<", 1e-9),
        b"\xa1\xb2\x3c\x4d": (">", 1e-9),
    }
    _PCAPNG_MAGIC = b"\x0a\x0d\x0d\x0a"
    magic_bytes = [*_PCAP_MAGIC, _PCAPNG_MAGIC]

    def __init__(self):
        self._scapy_available = self._check_scapy()

    @staticmethod
    def _check_scapy() -> bool:
        try:
            import scapy  # noqa: F401
            return True
        except ImportError:
            return False

    # ------------------------------------------------------------------ #
    # Detection
    # ------------------------------------------------------------------ #
    def detect(self, file_path: Path, peek: bytes) -> float:
        if peek[:4] in self._PCAP_MAGIC:
            return 1.0
        if peek[:4] == self._PCAPNG_MAGIC:
            return 0.9
        ext = file_path.suffix.lower()
        if ext in self.supported_extensions:
            return 0.5
        return 0.0

    # ------------------------------------------------------------------ #
    # Parsing
    # ------------------------------------------------------------------ #
    def parse(
        self,
        file_path: Path,
        cancel=None,
        *,
        on_packet: Optional[Callable[[PacketInfo], None]] = None,
        keep_packets: Optional[int] = None,
    ) -> PcapParseResult:
        """Parse ``file_path`` incrementally.

        ``on_packet`` sees every packet.  ``keep_packets`` limits how many stay
        in the result, so that a capture of any size can be read; None keeps all.
        ``cancel`` is an optional callable returning True to abort early.
        """
        result = PcapParseResult(format_detected="unknown")
        first_ts: Optional[float] = None
        last_ts: Optional[float] = None
        try:
            with file_path.open("rb") as f:
                magic = f.read(4)
                if magic in self._PCAP_MAGIC:
                    result.format_detected = "pcap"
                    frames = self._read_pcap(f, magic, result)
                elif magic == self._PCAPNG_MAGIC:
                    result.format_detected = "pcapng"
                    f.seek(0)
                    frames = self._read_pcapng(f, result)
                else:
                    result.diagnostics.append(f"Unrecognized capture format: {file_path}")
                    return result

                for timestamp, linktype, data, original_length in frames:
                    if cancel and cancel():
                        result.diagnostics.append("Parse cancelled by user")
                        break
                    first_ts = timestamp if first_ts is None else min(first_ts, timestamp)
                    last_ts = timestamp if last_ts is None else max(last_ts, timestamp)
                    pkt = self._decode_packet(data, linktype, result)
                    if pkt is None:
                        continue
                    pkt.epoch = timestamp
                    pkt.timestamp = self._ts_to_iso(timestamp)
                    pkt.length = original_length
                    self._record(result, pkt, keep_packets)
                    if on_packet:
                        on_packet(pkt)
        except OSError as exc:
            result.diagnostics.append(f"Cannot read {file_path}: {exc}")
        except Exception:  # pragma: no cover - defensive
            log.exception("Capture parse failed for %s", file_path)
            result.diagnostics.append("Unexpected capture parse error")

        if first_ts is not None and last_ts is not None:
            result.capture_start = self._ts_to_iso(first_ts)
            result.capture_end = self._ts_to_iso(last_ts)
        return result

    # ---- file formats ------------------------------------------------- #
    def _read_pcap(self, f: BinaryIO, magic: bytes, result: PcapParseResult) -> Iterator[Frame]:
        endian, resolution = self._PCAP_MAGIC[magic]
        header = f.read(20)
        if len(header) < 20:
            result.diagnostics.append("File too small for PCAP header")
            return
        linktype = struct.unpack(endian + "I", header[16:20])[0] & 0xFFFF
        record = struct.Struct(endian + "IIII")
        while True:
            head = f.read(16)
            if len(head) < 16:
                return
            seconds, fraction, captured, original = record.unpack(head)
            if captured > MAX_FRAME_BYTES:
                result.diagnostics.append("Invalid packet length; the file looks corrupt")
                return
            data = f.read(captured)
            if len(data) < captured:
                result.diagnostics.append("Truncated packet data")
                return
            yield seconds + fraction * resolution, linktype, data, original

    def _read_pcapng(self, f: BinaryIO, result: PcapParseResult) -> Iterator[Frame]:
        endian = "<"
        interfaces: list[tuple[int, float]] = []  # (link type, seconds per tick)
        while True:
            head = f.read(8)
            if len(head) < 8:
                return
            if head[:4] == self._PCAPNG_MAGIC:
                # A section header sets the byte order for everything after it.
                order = f.read(4)
                endian = "<" if order == b"\x4d\x3c\x2b\x1a" else ">"
                interfaces = []
                length = struct.unpack(endian + "I", head[4:])[0]
                consumed = 12
                block_type = 0
            else:
                block_type, length = struct.unpack(endian + "II", head)
                consumed = 8
            if length < 12 or length > MAX_FRAME_BYTES + 4096:
                result.diagnostics.append("Invalid PCAPNG block; stopped reading")
                return
            body = f.read(length - consumed)
            if len(body) < length - consumed:
                result.diagnostics.append("Truncated PCAPNG block")
                return
            body = body[:-4]  # drop the repeated block length

            if block_type == 1 and len(body) >= 8:  # interface description
                linktype = struct.unpack_from(endian + "H", body)[0]
                interfaces.append((linktype, self._ts_resolution(body[8:], endian)))
            elif block_type == 6 and len(body) >= 20:  # enhanced packet
                iface, high, low, captured, original = struct.unpack_from(endian + "IIIII", body)
                linktype, tick = interfaces[iface] if iface < len(interfaces) else (LINKTYPE_ETHERNET, 1e-6)
                yield ((high << 32) | low) * tick, linktype, body[20 : 20 + captured], original
            elif block_type == 3:
                # Simple packet blocks carry no timestamp, so rules cannot use them.
                note = "Packets without timestamps were skipped"
                if note not in result.diagnostics:
                    result.diagnostics.append(note)

    @staticmethod
    def _ts_resolution(options: bytes, endian: str) -> float:
        pos = 0
        while pos + 4 <= len(options):
            code, length = struct.unpack_from(endian + "HH", options, pos)
            if code == 0:
                break
            if code == 9 and length == 1 and pos + 4 < len(options):
                value = options[pos + 4]
                return 2.0 ** -(value & 0x7F) if value & 0x80 else 10.0**-value
            pos += 4 + length + (-length % 4)
        return 1e-6

    # ---- packet decoding --------------------------------------------- #
    def _decode_packet(self, data: bytes, linktype: int, result: PcapParseResult) -> Optional[PacketInfo]:
        offset = 0
        if linktype == LINKTYPE_ETHERNET:
            if len(data) < 14:
                return None
            ethertype = struct.unpack_from("!H", data, 12)[0]
            offset = 14
            while ethertype in (0x8100, 0x88A8) and offset + 4 <= len(data):  # VLAN tags
                ethertype = struct.unpack_from("!H", data, offset + 2)[0]
                offset += 4
        elif linktype == LINKTYPE_LINUX_SLL:
            if len(data) < 16:
                return None
            ethertype = struct.unpack_from("!H", data, 14)[0]
            offset = 16
        else:
            if linktype == LINKTYPE_NULL:
                offset = 4
            if offset >= len(data):
                return None
            ethertype = ETHERTYPE_IPV6 if data[offset] >> 4 == 6 else ETHERTYPE_IPV4

        pkt = PacketInfo()
        if ethertype == ETHERTYPE_ARP:
            pkt.protocol = "arp"
            self._record_arp(data, offset, result)
            return pkt
        if ethertype == ETHERTYPE_IPV4:
            decoded = self._decode_ipv4(data, offset)
        elif ethertype == ETHERTYPE_IPV6:
            decoded = self._decode_ipv6(data, offset)
        else:
            pkt.protocol = "other"
            return pkt
        if decoded is None:
            return None
        pkt.src_ip, pkt.dst_ip, pkt.protocol, offset, end, first_fragment = decoded
        if first_fragment:
            self._decode_transport(data, offset, end, pkt)
        return pkt

    @staticmethod
    def _decode_ipv4(data: bytes, offset: int) -> Optional[tuple]:
        if offset + 20 > len(data):
            return None
        ihl = (data[offset] & 0x0F) * 4
        if data[offset] >> 4 != 4 or ihl < 20 or offset + ihl > len(data):
            return None
        total_length, _ident, fragment = struct.unpack_from("!HHH", data, offset + 2)
        # A zero length means the network card filled it in after capture.
        end = min(len(data), offset + total_length) if total_length >= ihl else len(data)
        protocol = data[offset + 9]
        return (
            socket.inet_ntoa(data[offset + 12 : offset + 16]),
            socket.inet_ntoa(data[offset + 16 : offset + 20]),
            _PROTOCOLS.get(protocol, str(protocol)),
            offset + ihl,
            end,
            fragment & 0x1FFF == 0,
        )

    @staticmethod
    def _decode_ipv6(data: bytes, offset: int) -> Optional[tuple]:
        if offset + 40 > len(data) or data[offset] >> 4 != 6:
            return None
        payload_length, protocol = struct.unpack_from("!HB", data, offset + 4)
        src = str(ipaddress.IPv6Address(data[offset + 8 : offset + 24]))
        dst = str(ipaddress.IPv6Address(data[offset + 24 : offset + 40]))
        offset += 40
        end = min(len(data), offset + payload_length) if payload_length else len(data)
        first_fragment = True
        while protocol in (0, 43, 44, 60) and offset + 8 <= end:  # extension headers
            if protocol == 44:
                first_fragment = struct.unpack_from("!H", data, offset + 2)[0] & 0xFFF8 == 0
                size = 8
            else:
                size = (data[offset + 1] + 1) * 8
            protocol = data[offset]
            offset += size
        return src, dst, _PROTOCOLS.get(protocol, str(protocol)), offset, end, first_fragment

    def _decode_transport(self, data: bytes, offset: int, end: int, pkt: PacketInfo) -> None:
        if pkt.protocol == "tcp" and offset + 4 <= len(data):
            pkt.src_port, pkt.dst_port = struct.unpack_from("!HH", data, offset)
            if offset + 14 > len(data):
                return
            pkt.tcp_flags = data[offset + 13]
            payload = data[offset + max(20, (data[offset + 12] >> 4) * 4) : end]
            pkt.payload_length = len(payload)
            if payload:
                self._inspect_tcp(payload, pkt)
        elif pkt.protocol == "udp" and offset + 4 <= len(data):
            pkt.src_port, pkt.dst_port = struct.unpack_from("!HH", data, offset)
            payload = data[offset + 8 : max(end, offset + 8)]
            pkt.payload_length = len(payload)
            if 53 in (pkt.src_port, pkt.dst_port):
                # The UDP length field is not trusted; short fixtures and offloading get it wrong.
                self._inspect_dns(data[offset + 8 :], pkt)
        elif pkt.protocol in ("icmp", "icmpv6"):
            pkt.payload_length = max(0, end - offset - 8)

    def _inspect_tcp(self, payload: bytes, pkt: PacketInfo) -> None:
        if 53 in (pkt.src_port, pkt.dst_port):
            self._inspect_dns(payload[2:], pkt)  # DNS over TCP has a length prefix
            return
        method, _, _ = payload[:10].partition(b" ")
        if method in _HTTP_METHODS:
            self._inspect_http(payload, pkt)
        elif payload[0] == 0x16:
            pkt.tls_sni = self._extract_sni(payload)
        elif pkt.dst_port == 23:
            pkt.cleartext_auth = "Telnet session"
        else:
            service = _CLEARTEXT_LOGINS.get(pkt.dst_port or 0)
            if service and _LOGIN_RE.match(payload):
                pkt.cleartext_auth = f"{service} login"

    @staticmethod
    def _inspect_http(payload: bytes, pkt: PacketInfo) -> None:
        head = payload[:8192].split(b"\r\n\r\n", 1)[0].decode("latin-1")
        request, *header_lines = head.split("\r\n")
        parts = request.split(" ")
        if len(parts) < 2:
            return
        headers = {}
        for line in header_lines:
            name, sep, value = line.partition(":")
            if sep:
                headers[name.strip().lower()] = value.strip()
        pkt.http_method = parts[0]
        pkt.http_uri = parts[1][:2000]
        pkt.http_host = headers.get("host", "")[:255] or None
        pkt.http_user_agent = headers.get("user-agent", "")[:300] or None
        if headers.get("authorization", "").lower().startswith("basic "):
            pkt.cleartext_auth = "HTTP Basic login"

    @staticmethod
    def _extract_sni(payload: bytes) -> Optional[str]:
        """Return the server name from a TLS ClientHello, if present."""
        try:
            if payload[5] != 1:
                return None
            pos = 9 + 2 + 32  # record + handshake headers, version, random
            pos += 1 + payload[pos]  # session id
            pos += 2 + struct.unpack_from("!H", payload, pos)[0]  # cipher suites
            pos += 1 + payload[pos]  # compression methods
            end = min(len(payload), pos + 2 + struct.unpack_from("!H", payload, pos)[0])
            pos += 2
            while pos + 4 <= end:
                kind, length = struct.unpack_from("!HH", payload, pos)
                pos += 4
                if kind == 0:
                    size = struct.unpack_from("!H", payload, pos + 3)[0]
                    return payload[pos + 5 : pos + 5 + size].decode("ascii", "replace")[:255] or None
                pos += length
        except (IndexError, struct.error):
            pass
        return None

    @staticmethod
    def _inspect_dns(message: bytes, pkt: PacketInfo) -> None:
        if len(message) < 12:
            return
        flags, questions = struct.unpack_from("!HH", message, 2)
        if flags & 0x8000 or questions < 1:  # replies repeat the question
            return
        labels = []
        pos = 12
        while pos < len(message) and message[pos] and message[pos] & 0xC0 == 0:
            size = message[pos]
            if pos + 1 + size > len(message):
                return
            labels.append(message[pos + 1 : pos + 1 + size].decode("ascii", errors="replace"))
            pos += 1 + size
        if labels:
            pkt.dns_query = ".".join(labels)
            if pos + 3 <= len(message):
                record_type = struct.unpack_from("!H", message, pos + 1)[0]
                pkt.dns_type = _DNS_TYPES.get(record_type, str(record_type))

    @staticmethod
    def _record_arp(data: bytes, offset: int, result: PcapParseResult) -> None:
        if offset + 28 > len(data) or struct.unpack_from("!H", data, offset + 2)[0] != ETHERTYPE_IPV4:
            return
        ip = socket.inet_ntoa(data[offset + 14 : offset + 18])
        if ip != "0.0.0.0":  # address probes do not claim an address
            result.arp_bindings.setdefault(ip, set()).add(data[offset + 8 : offset + 14].hex(":"))

    # ---- helpers ----------------------------------------------------- #
    @staticmethod
    def _ts_to_iso(ts: float) -> str:
        try:
            return datetime.fromtimestamp(ts, tz=timezone.utc).isoformat()
        except (OverflowError, OSError, ValueError):
            return ""

    def _record(self, result: PcapParseResult, pkt: PacketInfo, keep_packets: Optional[int]) -> None:
        if keep_packets is None or len(result.packets) < keep_packets:
            result.packets.append(pkt)
        result.packet_count += 1
        protocol = pkt.protocol or "unknown"
        result.protocol_counts[protocol] = result.protocol_counts.get(protocol, 0) + 1
        if len(result.addresses) < MAX_RECORDS:
            result.addresses.update(ip for ip in (pkt.src_ip, pkt.dst_ip) if ip)
        self._update_conversation(result, pkt)
        if len(result.dns_queries) >= MAX_RECORDS or len(result.http_requests) >= MAX_RECORDS:
            self._note_limit(result)
            return
        base = {"timestamp": pkt.timestamp, "src_ip": pkt.src_ip, "dst_ip": pkt.dst_ip}
        if pkt.dns_query:
            result.dns_queries.append({**base, "query_name": pkt.dns_query, "query_type": pkt.dns_type or ""})
        if pkt.http_method:
            result.http_requests.append(
                {
                    **base,
                    "kind": "HTTP",
                    "host": pkt.http_host or "",
                    "request": f"{pkt.http_method} {pkt.http_uri}",
                    "user_agent": pkt.http_user_agent or "",
                }
            )
        if pkt.tls_sni:
            result.http_requests.append(
                {**base, "kind": "TLS", "host": pkt.tls_sni, "request": "(encrypted)", "user_agent": ""}
            )

    @staticmethod
    def _note_limit(result: PcapParseResult) -> None:
        note = f"Lists stop at {MAX_RECORDS:,} entries; every packet was still checked for attacks"
        if note not in result.diagnostics:
            result.diagnostics.append(note)

    def _update_conversation(self, result: PcapParseResult, pkt: PacketInfo) -> None:
        conversations = result.conversations
        if not pkt.src_ip or not pkt.dst_ip:
            return
        # Order the endpoints so both directions map to the same entry.
        source, target = (pkt.src_ip, pkt.src_port), (pkt.dst_ip, pkt.dst_port)
        (a, pa), (b, pb) = sorted((source, target), key=lambda e: (e[0], e[1] or 0))
        key = f"{a}:{pa}->{b}:{pb}"

        conv = conversations.get(key)
        if conv is None:
            if len(conversations) >= MAX_RECORDS:
                self._note_limit(result)
                return
            conversations[key] = {
                "src_ip": a,
                "dst_ip": b,
                "src_port": pa,
                "dst_port": pb,
                "protocol": pkt.protocol,
                "packet_count": 1,
                "byte_count": pkt.length,
                "first_seen": pkt.timestamp,
                "last_seen": pkt.timestamp,
            }
        else:
            conv["packet_count"] += 1
            conv["byte_count"] += pkt.length
            conv["last_seen"] = pkt.timestamp
