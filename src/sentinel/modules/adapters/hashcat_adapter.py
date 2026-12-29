"""Hashcat adapter for SENTINEL.

Wraps an installed Hashcat executable for authorized, local password-audit
workflows using user-provided hashes and wordlists.

Per project specification section 9 (Hash intelligence) and section 11
(External CLI tool orchestration):

- Never claims a hash has been recovered without evidence
- Only operates on user-provided hashes and wordlists
- Never extracts credentials from systems without authorization
- Redacts sensitive results in reports by default
"""

from __future__ import annotations

from pathlib import Path
from typing import Optional

from sentinel.core.logging import get_logger
from sentinel.modules.adapters.base import AdapterField, AdapterInfo, AdapterResult, AdapterStatus, BaseAdapter

log = get_logger(__name__)


class HashcatAdapter(BaseAdapter):
    """Adapter for the Hashcat password recovery tool."""

    executable_name = "hashcat"
    version = "1.0"
    capabilities = ["hash-identification", "wordlist-audit"]
    requires_authorization = True
    fields = (
        AdapterField("hash_file", "Hash file", "file", required=True),
        AdapterField("wordlist", "Wordlist", "file", required=True),
        AdapterField("hash_type", "Hash type (mode)", "integer", default="0", minimum=0, maximum=99999),
        AdapterField("attack_mode", "Attack mode", "integer", default="0", minimum=0, maximum=9),
    )

    def validate_config(self, config: dict) -> list[str]:
        errors: list[str] = []
        hash_file = config.get("hash_file")
        wordlist = config.get("wordlist")
        if not hash_file:
            errors.append("hash_file is required")
        if not wordlist:
            errors.append("wordlist is required")
        if hash_file and not Path(hash_file).is_file():
            errors.append(f"Hash file not found: {hash_file}")
        if wordlist and not Path(wordlist).is_file():
            errors.append(f"Wordlist not found: {wordlist}")
        return errors

    def build_arguments(self, config: dict) -> list[str]:
        """Build Hashcat argument list.  Never uses shell interpolation."""
        argv = [
            self.executable_name,
            "--quiet",
            "--potfile-path",
            str(Path(config.get("potfile", ".sentinel_hashcat.potfile"))),
            "--outfile",
            str(Path(config.get("outfile", ".sentinel_hashcat.outfile"))),
            "--outfile-format",
            "2",
            str(config["hash_file"]),
            str(config["wordlist"]),
        ]
        # Optional attack mode (default 0 = straight).
        attack_mode = config.get("attack_mode", 0)
        argv.insert(1, "-a")
        argv.insert(2, str(attack_mode))
        # Optional hash type (default 0 = MD5).
        hash_type = config.get("hash_type", 0)
        argv.insert(1, "-m")
        argv.insert(2, str(hash_type))
        return argv

    def parse_output(self, stdout: str, stderr: str) -> list[dict]:
        """Parse Hashcat output into findings.

        Hashcat --outfile-format 2 produces: hash:plaintext
        """
        findings: list[dict] = []
        for line in stdout.splitlines():
            line = line.strip()
            if not line or ":" not in line:
                continue
            parts = line.split(":", 1)
            if len(parts) == 2:
                hash_value, plaintext = parts
                # Redact the recovered secret by default per spec section 9.
                findings.append(
                    {
                        "category": "hash_audit",
                        "severity": "warning",
                        "confidence": "high",
                        "title": "Hash recovered",
                        "explanation": (
                            "Hash was matched against the provided wordlist. "
                            "The plaintext is redacted by default."
                        ),
                        "observed_data": {
                            "hash_suffix": hash_value[-8:] if len(hash_value) > 8 else hash_value,
                            "hash_length": len(hash_value),
                        },
                        "interpretation": "The hash corresponds to a word in the supplied wordlist.",
                        "redacted": True,
                    }
                )
        return findings


def build_hashcat_result(
    adapter: HashcatAdapter,
    config: dict,
    *,
    timeout: Optional[float] = None,
    cancel=None,
) -> AdapterResult:
    """Convenience: run Hashcat with authorization check.

    Requires explicit ``authorized=True`` in config to run, per spec
    section 11 safety requirements.
    """
    if not config.get("authorized"):
        return AdapterResult(
            adapter_name=adapter.executable_name,
            command=[],
            status=AdapterStatus.FAILED,
            error="Hashcat auditing requires explicit authorization (set authorized=true)",
        )
    return adapter.run(config, timeout=timeout, cancel=cancel)

