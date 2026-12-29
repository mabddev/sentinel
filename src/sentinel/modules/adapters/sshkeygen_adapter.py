"""ssh-keygen fingerprint adapter for SENTINEL.

Lists the fingerprint, size, and type of public keys in a file such as
``id_ed25519.pub``, ``authorized_keys``, or ``known_hosts``.  It never
creates or changes keys.
"""

from __future__ import annotations

import re

from sentinel.modules.adapters.base import AdapterField, BaseAdapter
from sentinel.modules.adapters.helpers import (
    bounded_lines,
    validate_existing_file,
    validate_no_option_prefix,
)

_ROW_RE = re.compile(r"^(\d+)\s+(SHA256:\S+)\s+(.*?)\s*\(([\w-]+)\)$")
MIN_RSA_BITS = 2048


class SshKeygenAdapter(BaseAdapter):
    """Adapter for ``ssh-keygen -l`` fingerprint listing."""

    executable_name = "ssh-keygen"
    version = "1.0"
    capabilities = ["ssh-key-fingerprint", "weak-key-check", "offline"]
    version_args = ()  # ssh-keygen has no version flag
    install_hint = "It is part of OpenSSH."
    fields = (AdapterField("key_file", "Public key / authorized_keys file", "file", required=True),)

    @property
    def description(self) -> str:
        return "List SSH public key fingerprints and flag weak keys (read-only)"

    def validate_config(self, config: dict) -> list[str]:
        errors: list[str] = []
        validate_existing_file(config.get("key_file"), "key_file", errors)
        validate_no_option_prefix(config.get("key_file"), "key_file", errors)
        return errors

    def build_arguments(self, config: dict) -> list[str]:
        return [self.executable_name, "-l", "-E", "sha256", "-f", str(config["key_file"])]

    def parse_output(self, stdout: str, stderr: str) -> list[dict]:
        findings: list[dict] = []
        for line in bounded_lines(stdout):
            match = _ROW_RE.match(line)
            if match is None:
                continue
            bits, fingerprint, comment, key_type = match.groups()
            weak = key_type.startswith("DSA") or (key_type.startswith("RSA") and int(bits) < MIN_RSA_BITS)
            findings.append(
                {
                    "category": "ssh_key",
                    "severity": "warning" if weak else "info",
                    "confidence": "high",
                    "title": f"{'Weak ' if weak else ''}SSH key: {key_type} {bits}-bit",
                    "explanation": (
                        f"DSA keys and RSA keys under {MIN_RSA_BITS} bits should be replaced."
                        if weak
                        else "Fingerprint computed from the public key."
                    ),
                    "observed_data": {
                        "bits": int(bits),
                        "type": key_type,
                        "fingerprint": fingerprint,
                        "comment": comment[:200],
                    },
                }
            )
        return findings
