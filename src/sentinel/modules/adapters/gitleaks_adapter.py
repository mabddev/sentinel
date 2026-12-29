"""Gitleaks adapter for SENTINEL.

Searches local files for committed or leftover secrets.  Secret values are
redacted by Gitleaks itself and are never copied into findings.
"""

from __future__ import annotations

import json

from sentinel.modules.adapters.base import AdapterField, BaseAdapter
from sentinel.modules.adapters.helpers import (
    MAX_FINDINGS,
    validate_existing_path,
    validate_no_option_prefix,
)


class GitleaksAdapter(BaseAdapter):
    """Adapter for Gitleaks directory scans (Gitleaks 8.19 or newer)."""

    executable_name = "gitleaks"
    version = "1.0"
    capabilities = ["secret-detection", "file-scanning", "offline"]
    version_args = ("version",)
    install_hint = "Version 8.19 or newer is required; see https://github.com/gitleaks/gitleaks."
    fields = (AdapterField("target", "Directory to scan", "directory", required=True),)

    @property
    def display_name(self) -> str:
        return "Gitleaks"

    @property
    def description(self) -> str:
        return "Find leaked keys and passwords in local files, redacted (read-only)"

    def validate_config(self, config: dict) -> list[str]:
        errors: list[str] = []
        validate_existing_path(config.get("target"), "target", errors)
        validate_no_option_prefix(config.get("target"), "target", errors)
        return errors

    def build_arguments(self, config: dict) -> list[str]:
        return [
            self.executable_name, "dir",
            "--redact", "--no-banner",
            "--exit-code", "0",  # finding leaks is a successful scan
            "--report-format", "json", "--report-path", "-",
            str(config["target"]),
        ]

    def parse_output(self, stdout: str, stderr: str) -> list[dict]:
        try:
            records = json.loads(stdout or "[]")
        except ValueError:
            return []
        if not isinstance(records, list):
            return []
        findings: list[dict] = []
        for record in records[:MAX_FINDINGS]:
            if not isinstance(record, dict):
                continue
            rule = str(record.get("RuleID", "unknown"))[:120]
            # "Secret", "Match" and "Line" are deliberately left out.
            findings.append(
                {
                    "category": "exposed_secret",
                    "severity": "high",
                    "confidence": "medium",
                    "title": f"Possible secret: {rule}",
                    "explanation": (
                        "A file contains text that looks like a credential. "
                        "Confirm it is real, then revoke it; deleting the text alone is not enough."
                    ),
                    "observed_data": {
                        "rule": rule,
                        "description": str(record.get("Description", ""))[:200],
                        "file": str(record.get("File", ""))[:300],
                        "line": record.get("StartLine"),
                    },
                    "redacted": True,
                }
            )
        return findings
