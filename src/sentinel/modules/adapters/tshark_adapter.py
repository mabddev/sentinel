"""TShark adapter for SENTINEL.

Wraps an installed TShark executable for packet capture analysis.

TShark is optional — SENTINEL includes its own PCAP parser and does not
require TShark for core functionality.
"""

from __future__ import annotations

from typing import Optional

from sentinel.core.logging import get_logger
from sentinel.modules.adapters.base import AdapterResult, AdapterStatus, BaseAdapter

log = get_logger(__name__)


class TSharkAdapter(BaseAdapter):
    """Adapter for the TShark packet analyzer."""

    executable_name = "tshark"
    version = "1.0"
    capabilities = ["pcap-analysis", "protocol-dissection", "conversation-summary"]

    def validate_config(self, config: dict) -> list[str]:
        errors: list[str] = []
        capture_file = config.get("capture_file")
        if not capture_file:
            errors.append("capture_file is required")
        return errors

    def build_arguments(self, config: dict) -> list[str]:
        """Build TShark argument list.  Never uses shell interpolation."""
        argv = [self.executable_name, "-r", config["capture_file"]]

        # Optional read filter
        if config.get("read_filter"):
            argv.extend(["-Y", config["read_filter"]])

        # Output fields
        fields = config.get("fields", ["frame.number", "frame.time", "ip.src", "ip.dst", "proto"])
        for f in fields:
            argv.extend(["-T", "fields", "-e", f])

        return argv

    def parse_output(self, stdout: str, stderr: str) -> list[dict]:
        """Parse TShark output into findings."""
        findings: list[dict] = []
        for line in stdout.splitlines():
            line = line.strip()
            if not line:
                continue
            findings.append(
                {
                    "category": "packet",
                    "severity": "info",
                    "confidence": "high",
                    "title": "Packet record",
                    "explanation": "Packet captured from TShark output",
                    "observed_data": {"raw_line": line},
                }
            )
        return findings


def build_tshark_result(
    adapter: TSharkAdapter,
    config: dict,
    *,
    timeout: Optional[float] = None,
    cancel=None,
) -> AdapterResult:
    """Convenience: run TShark."""
    return adapter.run(config, timeout=timeout, cancel=cancel)

