"""John the Ripper adapter for SENTINEL.

Authorized, local password-audit workflow using user-provided hash files and
wordlists.  Requires explicit authorization.  Recovered secrets are never
included in findings or reports (redacted by default).
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Optional

from sentinel.modules.adapters.base import (
    AdapterField,
    AdapterResult,
    AdapterStatus,
    BaseAdapter,
)
from sentinel.modules.adapters.helpers import (
    bounded_lines,
    validate_existing_file,
    validate_no_option_prefix,
    validate_safe_option,
)

_LOADED_RE = re.compile(r"Loaded\s+(\d+)\s+password hash", re.IGNORECASE)
_CRACKED_RE = re.compile(r"(\d+)\s+password hash(?:es)?\s+cracked", re.IGNORECASE)


class JohnAdapter(BaseAdapter):
    """Adapter for John the Ripper (authorized local hash auditing only)."""

    executable_name = "john"
    version = "1.0"
    capabilities = ["authorized-hash-audit", "wordlist-audit"]
    version_args = ()  # john --version is unsupported on many builds
    requires_authorization = True
    fields = (
        AdapterField("hash_file", "Hash file", "file", required=True),
        AdapterField("wordlist", "Wordlist", "file", required=True),
        AdapterField("format", "Hash format (optional)", "text", placeholder="md5crypt, NT, ..."),
    )

    @property
    def description(self) -> str:
        return "Authorized local hash audit with a supplied wordlist (secrets redacted)"

    def validate_config(self, config: dict) -> list[str]:
        errors: list[str] = []
        validate_existing_file(config.get("hash_file"), "hash_file", errors)
        validate_existing_file(config.get("wordlist"), "wordlist", errors)
        validate_no_option_prefix(config.get("hash_file"), "hash_file", errors)
        validate_no_option_prefix(config.get("wordlist"), "wordlist", errors)
        validate_safe_option(config.get("format"), "format", errors, "A-Za-z0-9_-")
        if not config.get("authorized"):
            errors.append("John the Ripper auditing requires explicit authorization (authorized=true)")
        return errors

    def build_arguments(self, config: dict) -> list[str]:
        argv = [self.executable_name, f"--wordlist={config['wordlist']}"]
        if config.get("format"):
            argv.append(f"--format={config['format']}")
        argv.append(str(config["hash_file"]))
        return argv

    def run(
        self,
        config: dict,
        *,
        timeout: Optional[float] = None,
        cancel=None,
    ) -> AdapterResult:
        # John may create john.pot in its working directory.  Keep it next to
        # the user's hash file (or in an explicitly chosen directory) rather
        # than in SENTINEL's application directory.
        run_config = dict(config)
        if not run_config.get("cwd"):
            run_config["cwd"] = str(Path(config["hash_file"]).parent)
        return super().run(run_config, timeout=timeout, cancel=cancel)

    def parse_output(self, stdout: str, stderr: str) -> list[dict]:
        """Parse only aggregate counts; never emit recovered plaintext."""
        combined = stdout + "\n" + stderr
        findings: list[dict] = []
        loaded = _LOADED_RE.search(combined)
        cracked = _CRACKED_RE.search(combined)
        if loaded:
            findings.append(
                {
                    "category": "hash_audit",
                    "severity": "info",
                    "confidence": "high",
                    "title": "Hash file loaded",
                    "explanation": "John loaded hashes from the user-supplied file.",
                    "observed_data": {"loaded_hashes": int(loaded.group(1))},
                    "redacted": True,
                }
            )
        if cracked:
            findings.append(
                {
                    "category": "hash_audit",
                    "severity": "warning",
                    "confidence": "high",
                    "title": "Hashes matched wordlist",
                    "explanation": (
                        "John reported recovered hashes. Plaintext values are "
                        "redacted by default and are not stored in findings."
                    ),
                    "observed_data": {"cracked_hashes": int(cracked.group(1))},
                    "redacted": True,
                }
            )
        # Also detect direct candidate lines without ever including their text.
        for line in bounded_lines(stdout, limit=500):
            if ":" in line and line.split(":", 1)[0].strip().lower() not in {"loaded", "using"}:
                if not _LOADED_RE.search(line) and not _CRACKED_RE.search(line):
                    findings.append(
                        {
                            "category": "hash_audit",
                            "severity": "warning",
                            "confidence": "medium",
                            "title": "Potential recovered hash (redacted)",
                            "explanation": "A candidate line was observed; the value is redacted.",
                            "observed_data": {"line_length": len(line)},
                            "redacted": True,
                        }
                    )
                    break
        return findings


def build_john_result(
    adapter: JohnAdapter,
    config: dict,
    *,
    timeout: Optional[float] = None,
    cancel=None,
) -> AdapterResult:
    """Run John only with explicit authorization."""
    if not config.get("authorized"):
        return AdapterResult(
            adapter_name=adapter.executable_name,
            command=[],
            status=AdapterStatus.FAILED,
            error="John the Ripper auditing requires explicit authorization (authorized=true)",
        )
    return adapter.run(config, timeout=timeout, cancel=cancel)
