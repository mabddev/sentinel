"""OpenSSL X.509 certificate inspection adapter for SENTINEL.

Reads a local certificate file with ``openssl x509 -noout -text``.
Read-only and offline.
"""

from __future__ import annotations

import re

from sentinel.modules.adapters.base import AdapterField, BaseAdapter
from sentinel.modules.adapters.helpers import bounded_lines, validate_existing_file, validate_no_option_prefix

_DATE_RE = re.compile(r"Not (Before|After)\s*:\s*(.+)")


class OpenSSLAdapter(BaseAdapter):
    """Adapter for OpenSSL X.509 certificate inspection."""

    executable_name = "openssl"
    version = "1.0"
    capabilities = ["certificate-inspection", "x509", "offline"]
    version_args = ("version",)
    fields = (AdapterField("cert_file", "Certificate file (PEM/DER)", "file", required=True),)

    @property
    def display_name(self) -> str:
        return "OpenSSL x509"

    @property
    def description(self) -> str:
        return "Inspect a local X.509 certificate's subject, issuer, and validity (read-only)"

    def validate_config(self, config: dict) -> list[str]:
        errors: list[str] = []
        validate_existing_file(config.get("cert_file"), "cert_file", errors)
        validate_no_option_prefix(config.get("cert_file"), "cert_file", errors)
        return errors

    def build_arguments(self, config: dict) -> list[str]:
        return [self.executable_name, "x509", "-in", str(config["cert_file"]), "-noout", "-text"]

    def parse_output(self, stdout: str, stderr: str) -> list[dict]:
        findings: list[dict] = []
        for line in bounded_lines(stdout, limit=200):
            if line.startswith(("Subject:", "Issuer:", "Serial Number:")):
                key, _, value = line.partition(":")
                findings.append(
                    {
                        "category": "certificate_field",
                        "severity": "info",
                        "confidence": "high",
                        "title": f"Certificate {key.strip()}",
                        "explanation": "Field read from the local X.509 certificate.",
                        "observed_data": {key.strip().lower().replace(" ", "_"): value.strip()[:300]},
                    }
                )
            else:
                match = _DATE_RE.match(line)
                if match:
                    findings.append(
                        {
                            "category": "certificate_validity",
                            "severity": "info",
                            "confidence": "high",
                            "title": f"Certificate Not {match.group(1)}",
                            "explanation": "Validity date read from the local X.509 certificate.",
                            "observed_data": {f"not_{match.group(1).lower()}": match.group(2).strip()[:120]},
                        }
                    )
        return findings
