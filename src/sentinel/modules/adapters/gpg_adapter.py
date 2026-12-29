"""GnuPG signature verification adapter for SENTINEL.

Checks a detached signature against keys already in the user's keyring.  Key
lookups over the network are switched off.
"""

from __future__ import annotations

from sentinel.modules.adapters.base import AdapterField, BaseAdapter
from sentinel.modules.adapters.helpers import (
    bounded_lines,
    validate_existing_file,
    validate_no_option_prefix,
)

_PREFIX = "[GNUPG:] "
# GnuPG status keyword -> (severity, title)
_STATUS = {
    "GOODSIG": ("info", "Good signature"),
    "BADSIG": ("high", "Bad signature: file or signature was altered"),
    "EXPSIG": ("warning", "Signature has expired"),
    "EXPKEYSIG": ("warning", "Signed with an expired key"),
    "REVKEYSIG": ("high", "Signed with a revoked key"),
    "ERRSIG": ("warning", "Signature could not be checked"),
}


class GpgVerifyAdapter(BaseAdapter):
    """Adapter for ``gpg --verify`` with detached signatures."""

    executable_name = "gpg"
    version = "1.0"
    capabilities = ["signature-verification", "evidence-provenance", "offline"]
    success_exit_codes = (0, 1)  # 1 = bad signature, which is a valid answer
    install_hint = "Install GnuPG (package 'gnupg', or Gpg4win on Windows)."
    fields = (
        AdapterField("signature_file", "Detached signature (.sig/.asc)", "file", required=True),
        AdapterField("signed_file", "Signed file", "file", required=True),
    )

    @property
    def display_name(self) -> str:
        return "GnuPG verify"

    @property
    def description(self) -> str:
        return "Verify a file's detached signature using keys you already have (offline)"

    def validate_config(self, config: dict) -> list[str]:
        errors: list[str] = []
        for key in ("signature_file", "signed_file"):
            validate_existing_file(config.get(key), key, errors)
            validate_no_option_prefix(config.get(key), key, errors)
        return errors

    def build_arguments(self, config: dict) -> list[str]:
        return [
            self.executable_name, "--batch", "--no-auto-key-retrieve",
            "--status-fd", "1", "--verify",
            str(config["signature_file"]), str(config["signed_file"]),
        ]

    def parse_output(self, stdout: str, stderr: str) -> list[dict]:
        findings: list[dict] = []
        for line in bounded_lines(stdout, limit=200):
            if not line.startswith(_PREFIX):
                continue
            keyword, _, rest = line[len(_PREFIX):].partition(" ")
            if keyword not in _STATUS:
                continue
            severity, title = _STATUS[keyword]
            key_id, _, signer = rest.partition(" ")
            # ERRSIG is followed by numeric fields rather than a user ID.
            signer = "" if keyword == "ERRSIG" else signer
            findings.append(
                {
                    "category": "signature_check",
                    "severity": severity,
                    "confidence": "high",
                    "title": title,
                    "explanation": (
                        "Result reported by GnuPG. A good signature shows the key holder signed the file; "
                        "you must still confirm the key belongs to who you expect."
                    ),
                    "observed_data": {"status": keyword, "key_id": key_id[:80], "signer": signer[:200]},
                }
            )
        return findings
