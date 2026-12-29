"""ExifTool adapter for SENTINEL.

Extracts file metadata as JSON from user-supplied files or directories.
Read-only and offline.  Output is bounded for low-resource operation.
"""

from __future__ import annotations

import json

from sentinel.modules.adapters.base import AdapterField, BaseAdapter
from sentinel.modules.adapters.helpers import validate_existing_path, validate_no_option_prefix

MAX_RECORDS = 100
MAX_VALUE_LENGTH = 200


class ExifToolAdapter(BaseAdapter):
    """Adapter for ExifTool metadata extraction."""

    executable_name = "exiftool"
    version = "1.0"
    capabilities = ["metadata-extraction", "file-inspection", "offline"]
    version_args = ("-ver",)
    fields = (
        AdapterField("target", "File or directory", "text", required=True),
        AdapterField("recursive", "Include subdirectories", "choice", choices=("No", "Yes"), default="No"),
    )

    @property
    def description(self) -> str:
        return "Extract metadata from files as JSON (read-only)"

    def validate_config(self, config: dict) -> list[str]:
        errors: list[str] = []
        validate_existing_path(config.get("target"), "target", errors)
        validate_no_option_prefix(config.get("target"), "target", errors)
        return errors

    def build_arguments(self, config: dict) -> list[str]:
        argv = [self.executable_name, "-j", "-a"]
        if str(config.get("recursive", "No")).lower() in {"yes", "true", "1"}:
            argv.append("-r")
        argv.extend(["--", str(config["target"])])
        return argv

    def parse_output(self, stdout: str, stderr: str) -> list[dict]:
        try:
            records = json.loads(stdout or "[]")
        except (ValueError, TypeError):
            return []
        if not isinstance(records, list):
            return []
        findings: list[dict] = []
        for record in records[:MAX_RECORDS]:
            if not isinstance(record, dict):
                continue
            source = str(record.get("SourceFile", ""))[:300]
            # Preserve a bounded, stringified metadata summary without dumping
            # large binary previews or sensitive raw blobs.
            summary = {
                str(k)[:80]: str(v)[:MAX_VALUE_LENGTH]
                for k, v in record.items()
                if k != "SourceFile" and not str(k).lower().startswith("preview")
            }
            findings.append(
                {
                    "category": "file_metadata",
                    "severity": "info",
                    "confidence": "high",
                    "title": f"Metadata: {source or 'unknown'}",
                    "explanation": "Metadata extracted from the selected file with ExifTool.",
                    "observed_data": {"source_file": source, "metadata_fields": summary},
                    "redacted": True,
                }
            )
        return findings
