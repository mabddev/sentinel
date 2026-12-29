"""File type identification adapter for SENTINEL.

Calls ``file -b`` on a user-supplied file to identify its type by magic
bytes/content.  Read-only and offline.
"""

from __future__ import annotations

from sentinel.modules.adapters.base import AdapterField, BaseAdapter
from sentinel.modules.adapters.helpers import validate_existing_file, validate_no_option_prefix


class FileTypeAdapter(BaseAdapter):
    """Adapter for libmagic ``file`` utility."""

    executable_name = "file"
    version = "1.0"
    capabilities = ["file-type", "magic-detection", "offline"]
    fields = (AdapterField("target", "File to identify", "file", required=True),)

    @property
    def display_name(self) -> str:
        return "file (magic)"

    @property
    def description(self) -> str:
        return "Identify a file's type from its content (read-only)"

    def validate_config(self, config: dict) -> list[str]:
        errors: list[str] = []
        validate_existing_file(config.get("target"), "target", errors)
        validate_no_option_prefix(config.get("target"), "target", errors)
        return errors

    def build_arguments(self, config: dict) -> list[str]:
        return [self.executable_name, "-b", "--", str(config["target"])]

    def parse_output(self, stdout: str, stderr: str) -> list[dict]:
        line = stdout.strip().splitlines()[0].strip()[:400] if stdout.strip() else ""
        if not line:
            return []
        return [
            {
                "category": "file_type",
                "severity": "info",
                "confidence": "medium",
                "title": "Identified file type",
                "explanation": "Content-based file type description from libmagic.",
                "observed_data": {"description": line},
            }
        ]
