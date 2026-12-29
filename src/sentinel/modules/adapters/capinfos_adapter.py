"""Capinfos adapter for SENTINEL.

Summarizes a packet capture (type, packet count, time range, hashes) with
Wireshark's ``capinfos``.  Read-only and offline.
"""

from __future__ import annotations

from sentinel.modules.adapters.base import AdapterField, BaseAdapter
from sentinel.modules.adapters.helpers import (
    bounded_lines,
    validate_existing_file,
    validate_no_option_prefix,
)


class CapinfosAdapter(BaseAdapter):
    """Adapter for Wireshark's capture-file summary tool."""

    executable_name = "capinfos"
    version = "1.0"
    capabilities = ["capture-metadata", "evidence-provenance", "offline"]
    install_hint = "It ships with Wireshark (package 'wireshark-common' or 'wireshark-cli' on Linux)."
    fields = (AdapterField("capture_file", "PCAP/PCAPNG file", "file", required=True),)

    @property
    def description(self) -> str:
        return "Summarize a capture file: packet count, time range, and hashes (read-only)"

    def validate_config(self, config: dict) -> list[str]:
        errors: list[str] = []
        validate_existing_file(config.get("capture_file"), "capture_file", errors)
        validate_no_option_prefix(config.get("capture_file"), "capture_file", errors)
        return errors

    def build_arguments(self, config: dict) -> list[str]:
        # -M: exact machine-readable values instead of rounded ones ("12 k").
        return [self.executable_name, "-M", str(config["capture_file"])]

    def parse_output(self, stdout: str, stderr: str) -> list[dict]:
        summary: dict[str, str] = {}
        for line in bounded_lines(stdout, limit=60):
            key, sep, value = line.partition(":")
            if sep and value.strip():
                summary.setdefault(key.strip()[:80], value.strip()[:300])
        if not summary:
            return []
        return [
            {
                "category": "capture_summary",
                "severity": "info",
                "confidence": "high",
                "title": "Capture file summary",
                "explanation": "Metadata read from the capture file; timestamps depend on the capturing host's clock.",
                "observed_data": summary,
            }
        ]
