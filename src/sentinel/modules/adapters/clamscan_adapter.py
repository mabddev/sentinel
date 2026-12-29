"""ClamAV (clamscan) adapter for SENTINEL.

Read-only, offline signature scan of user-selected files or directories.
Signature matches are leads for human review, not definitive malware verdicts.
"""

from __future__ import annotations

from sentinel.modules.adapters.base import AdapterField, BaseAdapter
from sentinel.modules.adapters.helpers import (
    bounded_lines,
    validate_existing_path,
    validate_no_option_prefix,
)


class ClamscanAdapter(BaseAdapter):
    """Adapter for the ClamAV command-line scanner."""

    executable_name = "clamscan"
    version = "1.0"
    capabilities = ["signature-scan", "malware-screening", "offline"]
    success_exit_codes = (0, 1)  # 1 = signature found
    fields = (
        AdapterField("target", "File or directory", "text", required=True),
        AdapterField("recursive", "Scan directories recursively", "choice", choices=("No", "Yes"), default="Yes"),
    )

    @property
    def description(self) -> str:
        return "Scan files with local ClamAV virus signatures (read-only)"

    def validate_config(self, config: dict) -> list[str]:
        errors: list[str] = []
        validate_existing_path(config.get("target"), "target", errors)
        validate_no_option_prefix(config.get("target"), "target", errors)
        return errors

    def build_arguments(self, config: dict) -> list[str]:
        argv = [self.executable_name]
        if str(config.get("recursive", "Yes")).lower() in {"yes", "true", "1"}:
            argv.append("-r")
        argv.extend(["--", str(config["target"])])
        return argv

    def parse_output(self, stdout: str, stderr: str) -> list[dict]:
        findings: list[dict] = []
        for line in bounded_lines(stdout, limit=500):
            if line.endswith(" FOUND"):
                body = line[: -len(" FOUND")]
                path, _, signature = body.rpartition(": ")
                if not signature:
                    continue
                findings.append(
                    {
                        "category": "malware_signature",
                        "severity": "high",
                        "confidence": "medium",
                        "title": f"ClamAV signature: {signature[:120]}",
                        "explanation": (
                            "A local ClamAV signature matched the file. "
                            "Verify the match before taking action; signatures can produce false positives."
                        ),
                        "observed_data": {"file": path[:300], "signature": signature[:160]},
                    }
                )
            elif line.endswith(" ERROR") or line.startswith("LibClamAV Error"):
                findings.append(
                    {
                        "category": "tool_error",
                        "severity": "info",
                        "confidence": "high",
                        "title": "ClamAV scan error",
                        "explanation": "A file could not be scanned.",
                        "observed_data": {"line": line[:300]},
                    }
                )
        return findings
