"""Authorized local hash-auditing workflow for SENTINEL.

Orchestrates hash-auditing jobs through the Hashcat adapter with explicit
authorization and redaction by default.

Per project specification section 9 (Hash intelligence) and section 11
(External CLI tool orchestration safety requirements).
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

from sentinel.core.job_manager import JobManager
from sentinel.core.logging import get_logger
from sentinel.modules.adapters.hashcat_adapter import HashcatAdapter, build_hashcat_result
from sentinel.modules.hashes.identification import identify_hash

log = get_logger(__name__)


@dataclass
class HashAuditJob:
    """A single hash-auditing job."""

    job_id: str = field(default_factory=lambda: uuid.uuid4().hex)
    hash_file: str = ""
    wordfile: str = ""
    hash_type: int = 0  # Hashcat hash mode
    attack_mode: int = 0  # 0 = straight
    authorized: bool = False
    redact_secrets: bool = True  # Redact recovered plaintexts by default
    status: str = "pending"  # pending | running | completed | failed | cancelled
    result: Optional[dict] = None
    error: Optional[str] = None


class HashAuditWorkflow:
    """Orchestrates authorized local hash-auditing jobs.

    Requires explicit authorization before running Hashcat.  Results are
    redacted by default.
    """

    def __init__(self, job_manager: JobManager):
        self._job_manager = job_manager
        self._adapter = HashcatAdapter()
        self._jobs: dict[str, HashAuditJob] = {}

    def is_adapter_available(self) -> bool:
        return self._adapter.is_available()

    def adapter_info(self) -> dict:
        info = self._adapter.info
        return {
            "name": info.name,
            "executable": info.executable,
            "version": info.version,
            "available": info.available,
            "capabilities": info.capabilities,
            "error": info.error,
        }

    def identify_hash(self, hash_value: str) -> Optional[dict]:
        """Identify the likely format of a single hash."""
        result = identify_hash(hash_value)
        return result.to_dict() if result else None

    def submit_audit(
        self,
        hash_file: str,
        wordfile: str,
        *,
        hash_type: int = 0,
        attack_mode: int = 0,
        authorized: bool = False,
        redact_secrets: bool = True,
        job_id: Optional[str] = None,
    ) -> str:
        """Submit a hash-auditing job to the background job manager.

        Requires ``authorized=True`` or the job will be rejected.

        Returns the job id.
        """
        if not authorized:
            raise ValueError(
                "Hash auditing requires explicit authorization. "
                "Set authorized=true to confirm you have the right to "
                "audit these hashes."
            )

        if not Path(hash_file).is_file():
            raise FileNotFoundError(f"Hash file not found: {hash_file}")
        if not Path(wordfile).is_file():
            raise FileNotFoundError(f"Wordlist not found: {wordfile}")

        job = HashAuditJob(
            hash_file=hash_file,
            wordfile=wordfile,
            hash_type=hash_type,
            attack_mode=attack_mode,
            authorized=authorized,
            redact_secrets=redact_secrets,
        )
        self._jobs[job.job_id] = job

        config = {
            "hash_file": hash_file,
            "wordlist": wordfile,
            "hash_type": hash_type,
            "attack_mode": attack_mode,
            "authorized": True,
            "potfile": f".sentinel_hashcat_{job.job_id}.potfile",
            "outfile": f".sentinel_hashcat_{job.job_id}.outfile",
        }

        def _run(cancel=None):
            job.status = "running"
            result = build_hashcat_result(self._adapter, config, cancel=cancel)
            if result.status == AdapterStatus.CANCELLED:
                job.status = "cancelled"
                job.error = "Cancelled by user"
            elif result.status == AdapterStatus.FAILED:
                job.status = "failed"
                job.error = result.error or "Unknown error"
            else:
                job.status = "completed"
                findings = result.findings
                if redact_secrets:
                    for f in findings:
                        if f.get("redacted"):
                            f["explanation"] = (
                                "Hash was recovered but the plaintext is "
                                "redacted.  Enable secret disclosure to view."
                            )
                job.result = {
                    "findings": findings,
                    "stdout": result.stdout,
                    "stderr": result.stderr,
                    "exit_code": result.exit_code,
                    "duration_seconds": result.duration_seconds,
                }
            return job.result

        from sentinel.modules.adapters.base import AdapterStatus

        self._job_manager.submit(_run, job_id=job.job_id)
        return job.job_id

    def get_job(self, job_id: str) -> Optional[HashAuditJob]:
        return self._jobs.get(job_id)

    def cancel_job(self, job_id: str) -> bool:
        job = self._jobs.get(job_id)
        if job is None:
            return False
        return self._job_manager.cancel(job_id)

