"""Checksum utility adapter for SENTINEL.

Computes a cryptographic checksum of a user-selected file using an installed
coreutils hashing executable (``sha256sum``, ``sha1sum``, or ``md5sum``).
Read-only and offline; provides verifiable evidence provenance.
"""

from __future__ import annotations

import re

from sentinel.modules.adapters.base import AdapterField, BaseAdapter
from sentinel.modules.adapters.helpers import validate_existing_file, validate_no_option_prefix

# "<digest>  <path>" (text) or "<digest> *<path>" (binary).  A leading backslash
# means the path is escaped, which is always the case for Windows paths.
_LINE_RE = re.compile(r"^(\\?)([0-9a-fA-F]{32,128}) [ *](.+)$")
_ESCAPES = {"\\\\": "\\", "\\n": "\n", "\\r": "\r"}

_ALLOWED = ("sha256sum", "sha1sum", "md5sum")


class HashsumAdapter(BaseAdapter):
    """Adapter for GNU coreutils checksum tools."""

    executable_name = "sha256sum"
    version = "1.0"
    capabilities = ["file-checksum", "evidence-provenance", "offline"]
    fields = (
        AdapterField("target", "File to hash", "file", required=True),
        AdapterField("algorithm", "Algorithm", "choice", choices=_ALLOWED, default="sha256sum"),
    )

    @property
    def display_name(self) -> str:
        return "Checksum utility"

    @property
    def description(self) -> str:
        return "Compute SHA-256/SHA-1/MD5 checksum of a file (read-only)"

    def validate_config(self, config: dict) -> list[str]:
        errors: list[str] = []
        validate_existing_file(config.get("target"), "target", errors)
        validate_no_option_prefix(config.get("target"), "target", errors)
        if config.get("algorithm") and config["algorithm"] not in _ALLOWED:
            errors.append(f"algorithm must be one of: {', '.join(_ALLOWED)}")
        return errors

    def build_arguments(self, config: dict) -> list[str]:
        algo = config.get("algorithm", "sha256sum")
        if algo not in _ALLOWED:
            raise ValueError(f"Unsupported algorithm: {algo}")
        return [algo, "--", str(config["target"])]

    def run(self, config, *, timeout=None, cancel=None):
        result = super().run(config, timeout=timeout, cancel=cancel)
        if result.command:
            result.adapter_name = result.command[0]
        return result

    def parse_output(self, stdout: str, stderr: str) -> list[dict]:
        line = stdout.strip().splitlines()[0].strip() if stdout.strip() else ""
        match = _LINE_RE.match(line)
        if match is None:
            return []
        escaped, digest, path = match.groups()
        if escaped:
            path = re.sub(r"\\[\\nr]", lambda m: _ESCAPES[m.group()], path)
        return [
            {
                "category": "file_checksum",
                "severity": "info",
                "confidence": "high",
                "title": f"Computed {len(digest) * 4}-bit checksum",
                "explanation": "Checksum computed locally over the selected file.",
                "observed_data": {"digest": digest, "file": path[:300]},
            }
        ]
