"""Journalctl read-only local log adapter for SENTINEL.

Queries the local systemd journal with ``--no-pager`` and a bounded line
count.  Read-only; no system logs are modified or deleted.
"""

from __future__ import annotations

from sentinel.modules.adapters.base import AdapterField, BaseAdapter
from sentinel.modules.adapters.helpers import bounded_lines, validate_safe_option


class JournalctlAdapter(BaseAdapter):
    """Adapter for read-only systemd journal queries."""

    executable_name = "journalctl"
    version = "1.0"
    capabilities = ["local-journal", "read-only", "linux-only"]
    fields = (
        AdapterField("unit", "Systemd unit (optional)", "text", placeholder="sshd.service"),
        AdapterField("since", "Since (optional)", "text", placeholder="2026-01-01 00:00:00"),
        AdapterField("lines", "Maximum lines", "integer", default="100", minimum=1, maximum=5000),
    )

    @property
    def description(self) -> str:
        return "Read local systemd journal entries (read-only, bounded)"

    def validate_config(self, config: dict) -> list[str]:
        errors: list[str] = []
        validate_safe_option(config.get("unit"), "unit", errors, "A-Za-z0-9_.@-")
        validate_safe_option(config.get("since"), "since", errors, "")
        try:
            lines = int(config.get("lines", 100))
            if not 1 <= lines <= 5000:
                errors.append("lines must be between 1 and 5000")
        except (TypeError, ValueError):
            errors.append("lines must be an integer")
        return errors

    def build_arguments(self, config: dict) -> list[str]:
        argv = [
            self.executable_name,
            "--no-pager",
            "-n",
            str(int(config.get("lines", 100))),
            "-o",
            "short-iso",
        ]
        if config.get("unit"):
            argv.append(f"--unit={config['unit']}")
        if config.get("since"):
            argv.append(f"--since={config['since']}")
        return argv

    def parse_output(self, stdout: str, stderr: str) -> list[dict]:
        return [
            {
                "category": "journal_entry",
                "severity": "info",
                "confidence": "high",
                "title": "Journal entry",
                "explanation": "Read-only entry from the local systemd journal.",
                "observed_data": {"line": line[:400]},
            }
            for line in bounded_lines(stdout, limit=500)
        ]
