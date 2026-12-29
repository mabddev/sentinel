"""TShark adapter for SENTINEL.

Wraps an installed TShark executable for packet capture analysis.

TShark is optional — SENTINEL includes its own PCAP parser and does not
require TShark for core functionality.
"""

from __future__ import annotations

from pathlib import Path
from typing import Optional

from sentinel.core.logging import get_logger
from sentinel.modules.adapters.base import AdapterField, AdapterResult, AdapterStatus, BaseAdapter

log = get_logger(__name__)


class TSharkAdapter(BaseAdapter):
    """Adapter for the TShark packet analyzer."""

    executable_name = "tshark"
    version = "1.0"
    capabilities = ["pcap-analysis", "protocol-dissection", "conversation-summary"]
    version_args = ("-v",)
    fields = (
        AdapterField("capture_file", "Capture file", "file", required=True),
        AdapterField("read_filter", "Display filter", "text", placeholder="ip.addr == 192.0.2.1"),
    )

    def validate_config(self, config: dict) -> list[str]:
        errors: list[str] = []
        capture_file = config.get("capture_file")
        if not capture_file:
            errors.append("capture_file is required")
        elif not Path(capture_file).is_file():
            errors.append(f"Capture file not found: {capture_file}")
        return errors

    def build_arguments(self, config: dict) -> list[str]:
        """Build TShark argument list.  Never uses shell interpolation."""
        argv = [self.executable_name, "-r", config["capture_file"]]

        # Optional read filter
        if config.get("read_filter"):
            argv.extend(["-Y", config["read_filter"]])

        # Output fields (-T fields once, followed by -e for each field)
        argv.extend(["-T", "fields"])
        fields = config.get("fields") or ["frame.number", "frame.time", "ip.src", "ip.dst", "proto"]
        for f in fields:
            argv.extend(["-e", str(f)])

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

