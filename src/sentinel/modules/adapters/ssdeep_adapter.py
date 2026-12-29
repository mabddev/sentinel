"""ssdeep adapter for SENTINEL.

Computes a fuzzy (context-triggered piecewise) hash, which stays similar when
a file is slightly changed.  Read-only and offline.
"""

from __future__ import annotations

import re

from sentinel.modules.adapters.base import AdapterField, BaseAdapter
from sentinel.modules.adapters.helpers import (
    bounded_lines,
    validate_existing_file,
    validate_no_option_prefix,
)

_ROW_RE = re.compile(r'^(\d+:[^:,]*:[^,]*),"(.*)"$')


class SsdeepAdapter(BaseAdapter):
    """Adapter for ssdeep fuzzy hashing."""

    executable_name = "ssdeep"
    version = "1.0"
    capabilities = ["fuzzy-hash", "file-similarity", "offline"]
    version_args = ("-V",)
    fields = (AdapterField("target", "File to hash", "file", required=True),)

    @property
    def description(self) -> str:
        return "Compute a fuzzy hash for comparing similar files (read-only)"

    def validate_config(self, config: dict) -> list[str]:
        errors: list[str] = []
        validate_existing_file(config.get("target"), "target", errors)
        validate_no_option_prefix(config.get("target"), "target", errors)
        return errors

    def build_arguments(self, config: dict) -> list[str]:
        return [self.executable_name, str(config["target"])]

    def parse_output(self, stdout: str, stderr: str) -> list[dict]:
        findings: list[dict] = []
        for line in bounded_lines(stdout, limit=10):
            match = _ROW_RE.match(line)
            if match is None:
                continue
            findings.append(
                {
                    "category": "fuzzy_hash",
                    "severity": "info",
                    "confidence": "high",
                    "title": "Computed ssdeep fuzzy hash",
                    "explanation": "Similar fuzzy hashes suggest similar content; they do not prove a common origin.",
                    "observed_data": {"ssdeep": match.group(1), "file": match.group(2)[:300]},
                }
            )
        return findings
