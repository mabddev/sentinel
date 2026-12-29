"""Tcpdump offline PCAP inspection adapter for SENTINEL.

Reads an existing capture with ``-r`` only — live interface capture is
intentionally not supported to prevent unauthorized network monitoring.
No shell interpolation; display/BPF expressions are validated and passed
as a single argv element.
"""

from __future__ import annotations

import re

from sentinel.modules.adapters.base import AdapterField, BaseAdapter
from sentinel.modules.adapters.helpers import (
    bounded_lines,
    validate_existing_file,
    validate_no_option_prefix,
    validate_safe_option,
)

_IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_PROTO_RE = re.compile(r"\b(IP|IPv6|ARP|TCP|UDP|ICMP|ICMP6)\b")


class TcpdumpAdapter(BaseAdapter):
    """Adapter for offline tcpdump capture reading."""

    executable_name = "tcpdump"
    version = "1.0"
    capabilities = ["offline-pcap", "packet-summary", "bpf-filter"]
    fields = (
        AdapterField("capture_file", "PCAP file", "file", required=True),
        AdapterField("filter", "BPF filter (optional)", "text", placeholder="tcp port 443"),
        AdapterField("max_packets", "Max packets", "integer", default="200", minimum=1, maximum=10000),
    )

    @property
    def description(self) -> str:
        return "Inspect a local PCAP offline with tcpdump (no live capture)"

    def validate_config(self, config: dict) -> list[str]:
        errors: list[str] = []
        validate_existing_file(config.get("capture_file"), "capture_file", errors)
        validate_no_option_prefix(config.get("capture_file"), "capture_file", errors)
        validate_safe_option(config.get("filter"), "filter", errors, "")
        try:
            count = int(config.get("max_packets", 200))
            if not 1 <= count <= 10000:
                errors.append("max_packets must be between 1 and 10000")
        except (TypeError, ValueError):
            errors.append("max_packets must be an integer")
        return errors

    def build_arguments(self, config: dict) -> list[str]:
        argv = [
            self.executable_name,
            "-nn",
            "-r",
            str(config["capture_file"]),
            "-c",
            str(int(config.get("max_packets", 200))),
        ]
        if config.get("filter"):
            argv.append(str(config["filter"]))
        return argv

    def parse_output(self, stdout: str, stderr: str) -> list[dict]:
        findings: list[dict] = []
        for line in bounded_lines(stdout, limit=500):
            ips = _IP_RE.findall(line)
            proto_match = _PROTO_RE.search(line)
            findings.append(
                {
                    "category": "packet_summary",
                    "severity": "info",
                    "confidence": "high",
                    "title": f"Packet: {proto_match.group(1) if proto_match else 'unknown'}",
                    "explanation": "Packet line read from the offline capture.",
                    "observed_data": {
                        "source_ip": ips[0] if ips else "",
                        "destination_ip": ips[1] if len(ips) > 1 else "",
                        "line": line[:300],
                    },
                }
            )
        return findings
