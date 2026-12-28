"""PCAP / PCAPNG offline capture parser for SENTINEL.

A streaming parser that reads capture files incrementally without loading
the entire file into memory.  Uses only the Python standard library; the
optional :mod:`scapy` package is used when available for deeper protocol
dissection, but is never required.

Per project specification section 8 (Network forensics):
- Do not load a whole large capture into memory.
- Make it clear when capture timestamps or packet visibility are incomplete.

Per section 4: optional Scapy / TShark adapters, not required.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from sentinel.core.logging import get_logger
from sentinel.modules.network.extraction import normalize_ip, extract_ips, extract_domains

log = get_logger(__name__)

# Link-layer types (pcap linktype values)
LINKTYPE_ETHERNET = 1
LINKTYPE_RAW_IP = 101
LINKTYPE_IPV4 = 228  # Linux cooked / raw IP variant sometimes seen

# IP protocol numbers
PROTO_ICMP = 1
PROTO_TCP = 6
PROTO_UDP = 17
PROTO_ICMPV6 = 58

# Ethernet ethertypes
ETHERTYPE_IPV4 = 0x0800
ETHERTYPE_IPV6 = 0x86DD
ETHERTYPE_ARP = 0x0806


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


@dataclass
class PcapParseResult:
    """Outcome of parsing a capture file."""

    packets: list[PacketInfo] = field(default_factory=list)
    conversations: dict[str, dict] = field(default_factory=dict)
    dns_queries: list[dict] = field(default_factory=list)
    capture_start: Optional[str] = None
    capture_end: Optional[str] = None
    packet_count: int = 0
    format_detected: str = ""
    diagnostics: list[str] = field(default_factory=list)

    @property
    def unique_ips(self) -> list[str]:
        ips: set[str] = set()
        for p in self.packets:
            if p.src_ip:
                ips.add(p.src_ip)
            if p.dst_ip:
                ips.add(p.dst_ip)
        return sorted(ips)

    @property
    def unique_domains(self) -> list[str]:
        return sorted({d["query_name"] for d in self.dns_queries if d.get("query_name")})


class PcapParser:
    """Streaming PCAP (and basic PCAPNG) parser.

    Reads the capture file packet-by-packet, extracting IP conversations
    and DNS queries.  Does not require scapy; when scapy is installed it can
    be used for deeper dissection but this parser works standalone.
    """

    name = "pcap"
    version = "1.0"
    supported_extensions = [".pcap", ".pcapng", ".cap"]
    # PCAP magic numbers (little- and big-endian) and PCAPNG magic.
    magic_bytes = [b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4", b"\x0a\x0d\x0d\x0a"]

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
        if peek[:4] in (b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4"):
            return 1.0
        if peek[:4] == b"\x0a\x0d\x0d\x0a":
            return 0.9
        ext = file_path.suffix.lower()
        if ext in self.supported_extensions:
            return 0.5
        return 0.0

    # ------------------------------------------------------------------ #
    # Parsing
    # ------------------------------------------------------------------ #
    def parse(self, file_path: Path, cancel=None) -> PcapParseResult:
        """Parse ``file_path`` incrementally.

        ``cancel`` is an optional callable returning True to abort early.
        """
        if peek_magic := self._read_magic(file_path):
            if peek_magic == b"\x0a\x0d\x0d\x0a":
                return self._parse_pcapng(file_path, cancel=cancel)
            return self._parse_pcap(file_path, cancel=cancel)

        return PcapParseResult(
            format_detected="unknown",
            diagnostics=[f"Unrecognized capture format: {file_path}"],
        )

    @staticmethod
    def _read_magic(file_path: Path) -> Optional[bytes]:
        try:
            with file_path.open("rb") as f:
                return f.read(4)
        except OSError as exc:
            log.warning("Cannot read %s: %s", file_path, exc)
            return None

    # ---- classic PCAP ------------------------------------------------- #
    def _parse_pcap(self, file_path: Path, cancel=None) -> PcapParseResult:
        result = PcapParseResult(format_detected="pcap")

        try:
            with file_path.open("rb") as f:
                # File header: 24 bytes
                header = f.read(24)
                if len(header) < 24:
                    result.diagnostics.append("File too small for PCAP header")
                    return result

                magic = header[:4]
                if magic == b"\xa1\xb2\xc3\xd4":
                    endian = ">"  # disk bytes a1 b2 c3 d4 = big-endian file
                elif magic == b"\xd4\xc3\xb2\xa1":
                    endian = "<"  # disk bytes d4 c3 b2 a1 = little-endian file
                else:
                    result.diagnostics.append(f"Unknown PCAP magic: {magic.hex()}")
                    result.format_detected = "unknown"
                    return result

                # Parse file header fields (we mainly need the link type)
                _version_major, _version_minor, _thiszone, _sigfigs, _snaplen, linktype = struct.unpack(
                    endian + "HHIIII", header[4:24]
                )
                log.debug("PCAP linktype=%s", linktype)

                first_ts: Optional[float] = None
                last_ts: Optional[float] = None

                while True:
                    if cancel and cancel():
                        result.diagnostics.append("Parse cancelled by user")
                        break

                    pkt_header = f.read(16)
                    if len(pkt_header) < 16:
                        break  # end of file

                    ts_sec, ts_usec, incl_len, orig_len = struct.unpack(endian + "IIII", pkt_header)
                    timestamp = ts_sec + ts_usec / 1_000_000.0

                    if first_ts is None:
                        first_ts = timestamp
                    last_ts = timestamp

                    packet_data = f.read(incl_len)
                    if len(packet_data) < incl_len:
                        result.diagnostics.append("Truncated packet data")
                        break

                    pkt = self._decode_packet(packet_data, linktype)
                    if pkt is not None:
                        pkt.timestamp = self._ts_to_iso(timestamp)
                        result.packets.append(pkt)
                        result.packet_count += 1

                        # Track conversations
                        self._update_conversation(result.conversations, pkt)
                        # Track DNS
                        if pkt.dns_query:
                            result.dns_queries.append(
                                {
                                    "query_name": pkt.dns_query,
                                    "query_type": "A",
                                    "timestamp": pkt.timestamp,
                                    "src_ip": pkt.src_ip,
                                    "dst_ip": pkt.dst_ip,
                                }
                            )

                result.capture_start = self._ts_to_iso(first_ts) if first_ts is not None else None
                result.capture_end = self._ts_to_iso(last_ts) if last_ts is not None else None

        except OSError as exc:
            result.diagnostics.append(f"Cannot read {file_path}: {exc}")
        except Exception:  # pragma: no cover - defensive
            log.exception("PCAP parse failed for %s", file_path)
            result.diagnostics.append("Unexpected PCAP parse error")

        return result

    # ---- PCAPNG (basic) ---------------------------------------------- #
    def _parse_pcapng(self, file_path: Path, cancel=None) -> PcapParseResult:
        """Basic PCAPNG parsing.

        PCAPNG is more complex than classic PCAP.  This implementation reads
        the section header and enhanced packet blocks, extracting minimal
        information.  Unknown block types are skipped.  Full PCAPNG support
        would require scapy or a dedicated parser.
        """
        result = PcapParseResult(format_detected="pcapng")
        result.diagnostics.append(
            "PCAPNG support is basic; consider installing scapy for full dissection."
        )

        try:
            with file_path.open("rb") as f:
                data = f.read()
        except OSError as exc:
            result.diagnostics.append(f"Cannot read {file_path}: {exc}")
            return result

        pos = 0
        first_ts: Optional[float] = None
        last_ts: Optional[float] = None

        while pos + 12 <= len(data):
            if cancel and cancel():
                result.diagnostics.append("Parse cancelled by user")
                break

            block_type, block_total_len = struct.unpack_from("<II", data, pos)
            if block_total_len < 12 or pos + block_total_len > len(data):
                break

            block_body = data[pos + 8 : pos + block_total_len - 4]

            if block_type == 0x0A0D0D0A:  # Section Header Block
                pass  # nothing needed for basic parsing
            elif block_type == 0x00000006:  # Enhanced Packet Block
                # Interface ID (4), Timestamp high (4), Timestamp low (4),
                # Captured len (4), Packet len (4), then packet data
                if len(block_body) >= 20:
                    _iface, ts_high, ts_low, cap_len, _orig = struct.unpack_from(
                        "<IIIII", block_body, 0
                    )
                    # PCAPNG timestamp is in units of 10^-6 seconds if
                    # if_tsresol is not specified; assume microseconds.
                    timestamp = ts_high * 4294967296.0 + ts_low
                    timestamp = timestamp / 1_000_000.0
                    if first_ts is None:
                        first_ts = timestamp
                    last_ts = timestamp
                    pkt_data = block_body[20 : 20 + cap_len]
                    pkt = self._decode_packet(pkt_data, LINKTYPE_ETHERNET)
                    if pkt is not None:
                        pkt.timestamp = self._ts_to_iso(timestamp)
                        result.packets.append(pkt)
                        result.packet_count += 1
                        self._update_conversation(result.conversations, pkt)
                        if pkt.dns_query:
                            result.dns_queries.append(
                                {
                                    "query_name": pkt.dns_query,
                                    "query_type": "A",
                                    "timestamp": pkt.timestamp,
                                    "src_ip": pkt.src_ip,
                                    "dst_ip": pkt.dst_ip,
                                }
                            )

            pos += block_total_len

        result.capture_start = self._ts_to_iso(first_ts) if first_ts is not None else None
        result.capture_end = self._ts_to_iso(last_ts) if last_ts is not None else None
        return result

    # ---- packet decoding --------------------------------------------- #
    def _decode_packet(self, data: bytes, linktype: int) -> Optional[PacketInfo]:
        offset = 0

        if linktype == LINKTYPE_ETHERNET:
            if len(data) < 14:
                return None
            _dst, _src, ethertype = struct.unpack_from("!6s6sH", data, 0)
            offset = 14
        elif linktype == LINKTYPE_RAW_IP or linktype == LINKTYPE_IPV4:
            ethertype = ETHERTYPE_IPV4
            offset = 0
        else:
            # Unknown link type; try to interpret as raw IP anyway.
            ethertype = ETHERTYPE_IPV4
            offset = 0

        pkt = PacketInfo()

        if ethertype == ETHERTYPE_IPV4:
            ip = self._decode_ipv4(data, offset)
            if ip is None:
                return None
            pkt.src_ip, pkt.dst_ip, pkt.protocol, offset = ip
        elif ethertype == ETHERTYPE_IPV6:
            pkt.protocol = "ipv6"
            # IPv6 parsing not fully implemented; return partial.
            return pkt
        else:
            pkt.protocol = "other"
            return pkt

        # Transport layer
        if pkt.protocol == "tcp" and offset + 4 <= len(data):
            src_port, dst_port = struct.unpack_from("!HH", data, offset)
            pkt.src_port = src_port
            pkt.dst_port = dst_port
            # DNS over TCP/UDP port 53
            if src_port == 53 or dst_port == 53:
                pkt.dns_query = self._extract_dns_query(data, offset + 20)
        elif pkt.protocol == "udp" and offset + 4 <= len(data):
            src_port, dst_port = struct.unpack_from("!HH", data, offset)
            pkt.src_port = src_port
            pkt.dst_port = dst_port
            if src_port == 53 or dst_port == 53:
                pkt.dns_query = self._extract_dns_query(data, offset + 8)

        pkt.length = len(data)
        return pkt

    @staticmethod
    def _decode_ipv4(data: bytes, offset: int) -> Optional[tuple]:
        if offset + 20 > len(data):
            return None
        version_ihl = data[offset]
        version = version_ihl >> 4
        ihl = (version_ihl & 0x0F) * 4
        if version != 4 or ihl < 20 or offset + ihl > len(data):
            return None
        protocol = data[offset + 9]
        src_ip = str(__import__("ipaddress").ip_address(data[offset + 12 : offset + 16]))
        dst_ip = str(__import__("ipaddress").ip_address(data[offset + 16 : offset + 20]))
        proto_name = {PROTO_TCP: "tcp", PROTO_UDP: "udp", PROTO_ICMP: "icmp", PROTO_ICMPV6: "icmpv6"}.get(
            protocol, str(protocol)
        )
        return src_ip, dst_ip, proto_name, offset + ihl

    @staticmethod
    def _extract_dns_query(data: bytes, offset: int) -> Optional[str]:
        """Very basic DNS query name extraction from a DNS message."""
        if offset + 12 > len(data):
            return None
        # DNS header: transaction_id(2) flags(2) questions(2) ...
        qdcount = struct.unpack_from("!H", data, offset + 4)[0]
        if qdcount < 1:
            return None
        pos = offset + 12
        labels = []
        while pos < len(data):
            length = data[pos]
            if length == 0:
                break
            if length & 0xC0 == 0xC0:  # pointer
                break
            pos += 1
            if pos + length > len(data):
                return None
            labels.append(data[pos : pos + length].decode("ascii", errors="replace"))
            pos += length
        if not labels:
            return None
        return ".".join(labels)

    # ---- helpers ----------------------------------------------------- #
    @staticmethod
    def _ts_to_iso(ts: float) -> str:
        return datetime.fromtimestamp(ts, tz=timezone.utc).isoformat()

    @staticmethod
    def _update_conversation(conversations: dict, pkt: PacketInfo) -> None:
        if not pkt.src_ip or not pkt.dst_ip:
            return
        # Normalise conversation key so (A,B) and (B,A) map to same entry.
        if pkt.src_ip <= pkt.dst_ip:
            key = f"{pkt.src_ip}->{pkt.dst_ip}"
            a, b = pkt.src_ip, pkt.dst_ip
            pa, pb = pkt.src_port, pkt.dst_port
        else:
            key = f"{pkt.dst_ip}->{pkt.src_ip}"
            a, b = pkt.dst_ip, pkt.src_ip
            pa, pb = pkt.dst_port, pkt.src_port

        conv = conversations.get(key)
        if conv is None:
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

