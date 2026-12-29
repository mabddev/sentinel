"""YARA adapter for SENTINEL.

Runs locally supplied YARA rule files against user-selected files or
directories.  Read-only, offline, and safe-by-default: a rule match is a
lead for human review, not proof of malware.
"""

from __future__ import annotations

from sentinel.modules.adapters.base import AdapterField, BaseAdapter
from sentinel.modules.adapters.helpers import (
    bounded_lines,
    validate_existing_file,
    validate_existing_path,
    validate_no_option_prefix,
)


class YaraAdapter(BaseAdapter):
    """Adapter for the YARA pattern-matching tool."""

    executable_name = "yara"
    version = "1.0"
    capabilities = ["rule-matching", "file-scanning", "offline"]
    fields = (
        AdapterField("rules_file", "Rules file (.yar/.yarc)", "file", required=True),
        AdapterField("target", "File or directory to scan", "text", required=True),
        AdapterField("recursive", "Scan directories recursively", "choice", choices=("No", "Yes"), default="No"),
    )

    @property
    def display_name(self) -> str:
        return "YARA"

    @property
    def description(self) -> str:
        return "Match local YARA rules against files or directories (read-only)"

    def validate_config(self, config: dict) -> list[str]:
        errors: list[str] = []
        validate_existing_file(config.get("rules_file"), "rules_file", errors)
        validate_existing_path(config.get("target"), "target", errors)
        validate_no_option_prefix(config.get("rules_file"), "rules_file", errors)
        validate_no_option_prefix(config.get("target"), "target", errors)
        return errors

    def build_arguments(self, config: dict) -> list[str]:
        argv = [self.executable_name]
        if str(config.get("recursive", "")).lower() in {"yes", "true", "1"}:
            argv.append("-r")
        argv.extend([str(config["rules_file"]), str(config["target"])])
        return argv

    def parse_output(self, stdout: str, stderr: str) -> list[dict]:
        findings: list[dict] = []
        for line in bounded_lines(stdout):
            parts = line.split(None, 1)
            if len(parts) != 2:
                continue
            rule, target = parts
            findings.append(
                {
                    "category": "yara_match",
                    "severity": "warning",
                    "confidence": "medium",
                    "title": f"YARA rule match: {rule[:120]}",
                    "explanation": (
                        "A locally supplied YARA rule matched this target. "
                        "Matches require manual review and are not proof of malicious activity."
                    ),
                    "observed_data": {"rule": rule[:120], "target": target[:300]},
                }
            )
        return findings
