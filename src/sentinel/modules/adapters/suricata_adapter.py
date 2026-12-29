"""Suricata offline PCAP adapter for SENTINEL.

Replays a capture file through an installed Suricata and reads the alerts it
writes to ``eve.json``.  Never listens on a live interface.
"""

from __future__ import annotations

import json
from itertools import islice
from pathlib import Path
from typing import Optional

from sentinel.core.logging import get_logger
from sentinel.modules.adapters.base import AdapterField, AdapterResult, BaseAdapter
from sentinel.modules.adapters.helpers import (
    MAX_FINDINGS,
    validate_existing_file,
    validate_no_option_prefix,
)

log = get_logger(__name__)

MAX_EVE_LINES = 500_000
# Suricata priorities: 1 is the most serious.
_SEVERITY = {1: "high", 2: "warning"}


class SuricataAdapter(BaseAdapter):
    """Adapter for offline Suricata IDS analysis."""

    executable_name = "suricata"
    version = "1.0"
    capabilities = ["ids-alerts", "offline-pcap", "offline"]
    version_args = ("-V",)
    fields = (
        AdapterField("capture_file", "PCAP file", "file", required=True),
        AdapterField("output_dir", "Log output directory", "directory", required=True,
                     help_text="Existing directory without an eve.json from an earlier run"),
        AdapterField("rules_file", "Rules file (optional)", "file",
                     help_text="Use only this rules file instead of the installed rule set"),
    )

    @property
    def display_name(self) -> str:
        return "Suricata"

    @property
    def description(self) -> str:
        return "Run local IDS rules over a PCAP and list the alerts (offline)"

    def validate_config(self, config: dict) -> list[str]:
        errors: list[str] = []
        validate_existing_file(config.get("capture_file"), "capture_file", errors)
        validate_no_option_prefix(config.get("capture_file"), "capture_file", errors)
        out = config.get("output_dir")
        if not out:
            errors.append("output_dir is required")
        elif not Path(str(out)).is_dir():
            errors.append(f"output_dir is not an existing directory: {out}")
        elif (Path(str(out)) / "eve.json").exists():
            # Suricata appends, so old alerts would be reported as new ones.
            errors.append("output_dir already contains eve.json; choose an empty directory")
        validate_no_option_prefix(out, "output_dir", errors)
        if config.get("rules_file"):
            validate_existing_file(config["rules_file"], "rules_file", errors)
            validate_no_option_prefix(config["rules_file"], "rules_file", errors)
        return errors

    def build_arguments(self, config: dict) -> list[str]:
        argv = [
            self.executable_name,
            "-r", str(config["capture_file"]),
            "-l", str(config["output_dir"]),
        ]
        if config.get("rules_file"):
            argv.extend(["-S", str(config["rules_file"])])
        return argv

    def run(self, config: dict, *, timeout: Optional[float] = None, cancel=None) -> AdapterResult:
        result = super().run(config, timeout=timeout, cancel=cancel)
        if result.exit_code == 0:
            result.findings = self._read_alerts(Path(str(config["output_dir"])) / "eve.json")
        return result

    def parse_output(self, stdout: str, stderr: str) -> list[dict]:
        return []  # Alerts are written to eve.json, not stdout.

    @staticmethod
    def _read_alerts(eve_file: Path) -> list[dict]:
        findings: list[dict] = []
        try:
            with eve_file.open("r", encoding="utf-8", errors="replace") as handle:
                for line in islice(handle, MAX_EVE_LINES):
                    try:
                        event = json.loads(line)
                    except ValueError:
                        continue
                    if not isinstance(event, dict) or not isinstance(event.get("alert"), dict):
                        continue
                    alert = event["alert"]
                    signature = str(alert.get("signature", "unknown"))[:200]
                    findings.append(
                        {
                            "category": "ids_alert",
                            "severity": _SEVERITY.get(alert.get("severity"), "info"),
                            "confidence": "medium",
                            "title": f"Suricata alert: {signature}",
                            "explanation": (
                                "A local Suricata rule matched traffic in the capture. "
                                "Alerts can be false positives and need manual review."
                            ),
                            "observed_data": {
                                "timestamp": event.get("timestamp"),
                                "signature_id": alert.get("signature_id"),
                                "signature": signature,
                                "rule_category": str(alert.get("category", ""))[:120],
                                "source_ip": event.get("src_ip"),
                                "source_port": event.get("src_port"),
                                "destination_ip": event.get("dest_ip"),
                                "destination_port": event.get("dest_port"),
                                "protocol": event.get("proto"),
                            },
                        }
                    )
                    if len(findings) >= MAX_FINDINGS:
                        break
        except OSError as exc:
            log.warning("Could not read Suricata log %s: %s", eve_file, exc)
        return findings
