"""Binwalk signature-scan adapter for SENTINEL.

Runs Binwalk in signature-only mode (never extraction) against a
user-supplied file.  Read-only and offline.
"""

from __future__ import annotations

from sentinel.modules.adapters.base import AdapterField, BaseAdapter
from sentinel.modules.adapters.helpers import (
    bounded_lines,
    validate_existing_file,
    validate_no_option_prefix,
)


class BinwalkAdapter(BaseAdapter):
    """Adapter for Binwalk embedded-signature identification."""

    executable_name = "binwalk"
    version = "1.0"
    capabilities = ["signature-scan", "embedded-files", "offline"]
    fields = (AdapterField("target", "File to scan", "file", required=True),)

    @property
    def description(self) -> str:
        return "Identify embedded file signatures without extracting (read-only)"

    def validate_config(self, config: dict) -> list[str]:
        errors: list[str] = []
        validate_existing_file(config.get("target"), "target", errors)
        validate_no_option_prefix(config.get("target"), "target", errors)
        return errors

    def build_arguments(self, config: dict) -> list[str]:
        # No -e / -M: extraction modes are intentionally unavailable.
        return [self.executable_name, str(config["target"])]

    def parse_output(self, stdout: str, stderr: str) -> list[dict]:
        findings: list[dict] = []
        for line in bounded_lines(stdout, limit=500):
            parts = line.split(None, 2)
            if len(parts) < 3 or not parts[0].isdigit():
                continue
            offset, hex_offset, description = parts
            findings.append(
                {
                    "category": "embedded_signature",
                    "severity": "info",
                    "confidence": "medium",
                    "title": f"Signature: {description[:120]}",
                    "explanation": (
                        "Binwalk detected a possible embedded signature. "
                        "Signature matches require manual verification."
                    ),
                    "observed_data": {
                        "offset": int(offset),
                        "hex_offset": hex_offset[:40],
                        "description": description[:200],
                    },
                }
            )
        return findings
