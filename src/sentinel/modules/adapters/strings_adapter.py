"""Strings adapter for SENTINEL.

Extracts printable strings from user-supplied binary or text files for
manual inspection.  Read-only, offline, and output-bounded.
"""

from __future__ import annotations

from sentinel.modules.adapters.base import AdapterField, BaseAdapter
from sentinel.modules.adapters.helpers import bounded_lines, validate_existing_file, validate_no_option_prefix


class StringsAdapter(BaseAdapter):
    """Adapter for GNU/binutils ``strings``."""

    executable_name = "strings"
    version = "1.0"
    capabilities = ["string-extraction", "binary-inspection", "offline"]
    version_args = ("-v",)
    fields = (
        AdapterField("target", "File to inspect", "file", required=True),
        AdapterField("min_length", "Minimum string length", "integer", default="4", minimum=1, maximum=256),
        AdapterField("max_lines", "Maximum lines to report", "integer", default="200", minimum=1, maximum=2000),
    )

    @property
    def description(self) -> str:
        return "Extract printable strings from a file for manual review (read-only)"

    def validate_config(self, config: dict) -> list[str]:
        errors: list[str] = []
        validate_existing_file(config.get("target"), "target", errors)
        validate_no_option_prefix(config.get("target"), "target", errors)
        try:
            min_len = int(config.get("min_length", 4))
            if not 1 <= min_len <= 256:
                errors.append("min_length must be between 1 and 256")
        except (TypeError, ValueError):
            errors.append("min_length must be an integer")
        try:
            max_lines = int(config.get("max_lines", 200))
            if not 1 <= max_lines <= 2000:
                errors.append("max_lines must be between 1 and 2000")
        except (TypeError, ValueError):
            errors.append("max_lines must be an integer")
        return errors

    def build_arguments(self, config: dict) -> list[str]:
        return [
            self.executable_name,
            "-n",
            str(int(config.get("min_length", 4))),
            "--",
            str(config["target"]),
        ]

    def parse_output(self, stdout: str, stderr: str) -> list[dict]:
        return self._to_findings(stdout, limit=200)

    @staticmethod
    def _to_findings(stdout: str, limit: int) -> list[dict]:
        return [
            {
                "category": "extracted_string",
                "severity": "info",
                "confidence": "high",
                "title": "Printable string",
                "explanation": "String extracted from the selected file; review in context.",
                "observed_data": {"value": line[:200]},
            }
            for line in bounded_lines(stdout, limit=max(1, min(2000, limit)))
        ]

    def run(self, config, *, timeout=None, cancel=None):
        result = super().run(config, timeout=timeout, cancel=cancel)
        limit = int(config.get("max_lines", 200))
        result.findings = self._to_findings(result.stdout, limit=limit)
        return result
