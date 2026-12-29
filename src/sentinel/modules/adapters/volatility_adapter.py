"""Volatility 3 adapter for SENTINEL.

Runs a fixed set of read-only listing plugins against a memory image.  The
``--offline`` flag stops Volatility downloading symbol tables, so a missing
table produces an error instead of a network request.
"""

from __future__ import annotations

import json

from sentinel.modules.adapters.base import AdapterField, BaseAdapter
from sentinel.modules.adapters.helpers import validate_existing_file, validate_no_option_prefix

MAX_ROWS = 1000
# Listing plugins only: none of these dump memory or files to disk.
_PLUGINS = (
    "windows.info",
    "windows.pslist",
    "windows.psscan",
    "windows.netscan",
    "windows.svcscan",
    "linux.pslist",
    "linux.lsmod",
    "mac.pslist",
)


class VolatilityAdapter(BaseAdapter):
    """Adapter for Volatility 3 memory forensics."""

    executable_name = "vol"
    version = "1.0"
    capabilities = ["memory-forensics", "process-listing", "offline"]
    version_args = ()  # no version flag, and starting it is slow
    install_hint = "Install Volatility 3, for example with 'pipx install volatility3'."
    fields = (
        AdapterField("image_file", "Memory image", "file", required=True),
        AdapterField("plugin", "Plugin", "choice", choices=_PLUGINS, default="windows.info"),
    )

    @property
    def display_name(self) -> str:
        return "Volatility 3"

    @property
    def description(self) -> str:
        return "List processes, connections, and services from a memory image (read-only)"

    def validate_config(self, config: dict) -> list[str]:
        errors: list[str] = []
        validate_existing_file(config.get("image_file"), "image_file", errors)
        validate_no_option_prefix(config.get("image_file"), "image_file", errors)
        if config.get("plugin", "windows.info") not in _PLUGINS:
            errors.append(f"plugin must be one of: {', '.join(_PLUGINS)}")
        return errors

    def build_arguments(self, config: dict) -> list[str]:
        plugin = config.get("plugin", "windows.info")
        if plugin not in _PLUGINS:
            raise ValueError(f"Unsupported plugin: {plugin}")
        return [
            self.executable_name, "-q", "--offline",
            "-r", "json", "-f", str(config["image_file"]), plugin,
        ]

    def parse_output(self, stdout: str, stderr: str) -> list[dict]:
        # A banner line may precede the JSON array.
        start = stdout.find("[")
        if start < 0:
            return []
        try:
            rows = json.loads(stdout[start:])
        except ValueError:
            return []
        findings: list[dict] = []
        for row in rows[:MAX_ROWS]:
            if not isinstance(row, dict):
                continue
            data = {str(k)[:80]: str(v)[:200] for k, v in row.items() if k != "__children" and v is not None}
            label = data.get("ImageFileName") or data.get("COMM") or data.get("Name") or data.get("Variable")
            findings.append(
                {
                    "category": "memory_artifact",
                    "severity": "info",
                    "confidence": "medium",
                    "title": f"Memory record: {label or 'entry'}",
                    "explanation": "Recovered from the memory image; smeared or damaged images can give wrong values.",
                    "observed_data": data,
                }
            )
        return findings
