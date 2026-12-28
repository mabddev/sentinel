"""Network forensics package for SENTINEL.

Provides offline PCAP/PCAPNG capture analysis, IP/domain extraction, and
correlation with imported logs and local indicators.

Per project specification sections 8 (Network forensics) and 4
(Technology choices — Scapy/TShark optional, never required).
"""

from sentinel.modules.network.pcap_parser import PcapParser, PcapParseResult
from sentinel.modules.network.extraction import extract_ips, extract_domains, normalize_ip

__all__ = [
    "PcapParser",
    "PcapParseResult",
    "extract_ips",
    "extract_domains",
    "normalize_ip",
]
