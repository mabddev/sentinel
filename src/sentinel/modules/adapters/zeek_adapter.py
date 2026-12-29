"""Zeek (Bro) offline PCAP analysis adapter for SENTINEL.

Runs an installed Zeek executable against a user-supplied PCAP file, writing
logs only inside an explicit user-chosen output directory (via ``cwd``).
Never captures live traffic; optional and never required for startup.
"""

from __future__ import annotations

from pathlib import Path
from typing import Optional

from sentinel.core.logging import get_logger
from sentinel.modules.adapters.base import (
    AdapterField,
    AdapterResult,
    AdapterStatus,
    BaseAdapter,
)
from sentinel.modules.adapters.helpers import bounded_lines, validate_existing_file, validate_existing_path, validate_no_option_prefix

log = get_logger(__name__)


class ZeekAdapter(BaseAdapter):
    """Adapter for offline Zeek PCAP analysis."""

    executable_name = "zeek"
    version = "1.0"
    capabilities = ["offline-pcap", "protocol-logs", "notice-logs"]
    version_args = ("-v",)
    fields = (
        AdapterField("capture_file", "PCAP file", "file", required=True),
        AdapterField("output_dir", "Log output directory", "directory", required=True,
                     help_text="Zeek writes log files here; directory must already exist"),
    )

    @property
    def description(self) -> str:
        return "Analyze a PCAP offline with Zeek and read generated conn/notice logs"

    def validate_config(self, config: dict) -> list[str]:
        errors: list[str] = []
        validate_existing_file(config.get("capture_file"), "capture_file", errors)
        out = config.get("output_dir")
        if not out:
            errors.append("output_dir is required")
        elif not Path(str(out)).is_dir():
            errors.append(f"output_dir is not an existing directory: {out}")
        validate_no_option_prefix(config.get("capture_file"), "capture_file", errors)
        return errors

    def build_arguments(self, config: dict) -> list[str]:
        # Zeek is always invoked in offline read mode (-r), never on a live interface.
        return [self.executable_name, "-r", str(config["capture_file"])]

    def _parse_zeek_logs(self, output_dir: str) -> list[dict]:
        """Parse tab-separated Zeek notice.log / conn.log into findings."""
        findings: list[dict] = []
        out_path = Path(output_dir)
        for name in ("notice.log", "conn.log"):
            log_file = out_path / name
            if not log_file.is_file():
                continue
            try:
                lines = log_file.read_text(encoding="utf-8", errors="replace").splitlines()
            except OSError as exc:
                log.warning("Could not read Zeek log %s: %s", log_file, exc)
                continue
            header: list[str] = []
            for raw in lines[:1500]:
                if raw.startswith("#fields"):
                    header = raw.split("\t")[1:]
                    continue
                if raw.startswith("#") or not raw.strip() or not header:
                    continue
                values = raw.split("\t")
                row = dict(zip(header, values))
                if name == "notice.log":
                    findings.append(
                        {
                            "category": "zeek_notice",
                            "severity": "warning",
                            "confidence": "medium",
                            "title": f"Zeek notice: {row.get('note', 'unknown')[:120]}",
                            "explanation": "Zeek emitted a notice while analyzing the offline capture.",
                            "observed_data": {
                                "note": row.get("note", "")[:120],
                                "msg": row.get("msg", "")[:300],
                                "src": row.get("src", "")[:120],
                                "dst": row.get("dst", "")[:120],
                            },
                        }
                    )
                else:
                    findings.append(
                        {
                            "category": "zeek_connection",
                            "severity": "info",
                            "confidence": "high",
                            "title": "Zeek connection record",
                            "explanation": "A connection was observed in the offline capture.",
                            "observed_data": {
                                "id.orig_h": row.get("id.orig_h", "")[:120],
                                "id.resp_h": row.get("id.resp_h", "")[:120],
                                "id.resp_p": row.get("id.resp_p", "")[:40],
                                "proto": row.get("proto", "")[:40],
                                "service": row.get("service", "")[:80],
                            },
                        }
                    )
        return findings[:1500]

    def run(
        self,
        config: dict,
        *,
        timeout: Optional[float] = None,
        cancel=None,
    ) -> AdapterResult:
        run_config = dict(config)
        if config.get("output_dir"):
            run_config["cwd"] = str(config["output_dir"])
        result = super().run(run_config, timeout=timeout, cancel=cancel)
        if result.status == AdapterStatus.COMPLETED and config.get("output_dir"):
            log_findings = self._parse_zeek_logs(str(config["output_dir"]))
            result.findings = (result.findings or []) + log_findings
        return result

    def parse_output(self, stdout: str, stderr: str) -> list[dict]:
        findings: list[dict] = []
        for line in bounded_lines(stderr, limit=100):
            if "error" in line.lower():
                findings.append(
                    {
                        "category": "zeek_error",
                        "severity": "info",
                        "confidence": "high",
                        "title": "Zeek diagnostic",
                        "explanation": "Zeek reported a diagnostic while processing the capture.",
                        "observed_data": {"line": line[:300]},
                    }
                )
        return findings
