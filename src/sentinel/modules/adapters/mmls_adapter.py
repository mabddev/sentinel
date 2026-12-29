"""Sleuth Kit ``mmls`` adapter for SENTINEL.

Lists the partitions of a disk image, including unallocated gaps.  Read-only
and offline; the image is never mounted.
"""

from __future__ import annotations

import re

from sentinel.modules.adapters.base import AdapterField, BaseAdapter
from sentinel.modules.adapters.helpers import (
    bounded_lines,
    validate_existing_file,
    validate_no_option_prefix,
)

_ROW_RE = re.compile(r"^\d+:\s+(\S+)\s+(\d+)\s+(\d+)\s+(\d+)\s+(.+)$")
_UNITS_RE = re.compile(r"Units are in (\d+)-byte sectors")


class MmlsAdapter(BaseAdapter):
    """Adapter for The Sleuth Kit's partition lister."""

    executable_name = "mmls"
    version = "1.0"
    capabilities = ["disk-image", "partition-table", "offline"]
    version_args = ("-V",)
    install_hint = "It is part of The Sleuth Kit (package 'sleuthkit')."
    fields = (AdapterField("image_file", "Disk image", "file", required=True),)

    @property
    def display_name(self) -> str:
        return "Sleuth Kit mmls"

    @property
    def description(self) -> str:
        return "List partitions and unallocated space in a disk image (read-only)"

    def validate_config(self, config: dict) -> list[str]:
        errors: list[str] = []
        validate_existing_file(config.get("image_file"), "image_file", errors)
        validate_no_option_prefix(config.get("image_file"), "image_file", errors)
        return errors

    def build_arguments(self, config: dict) -> list[str]:
        return [self.executable_name, str(config["image_file"])]

    def parse_output(self, stdout: str, stderr: str) -> list[dict]:
        units = _UNITS_RE.search(stdout)
        sector_size = int(units.group(1)) if units else None
        findings: list[dict] = []
        for line in bounded_lines(stdout, limit=500):
            match = _ROW_RE.match(line)
            if match is None:
                continue
            slot, start, end, length, description = match.groups()
            findings.append(
                {
                    "category": "disk_partition",
                    "severity": "info",
                    "confidence": "high",
                    "title": f"Partition entry: {description[:120]}",
                    "explanation": "Entry read from the disk image's partition table.",
                    "observed_data": {
                        "slot": slot,
                        "start_sector": int(start),
                        "end_sector": int(end),
                        "sector_count": int(length),
                        "size_bytes": int(length) * sector_size if sector_size else None,
                        "description": description[:200],
                    },
                }
            )
        return findings
