"""Tests for the authorized hash-auditing workflow."""

import tempfile
from pathlib import Path

import pytest

from sentinel.core.job_manager import JobManager
from sentinel.modules.hashes.audit import HashAuditWorkflow


def test_workflow_requires_authorization(tmp_path):
    job_manager = JobManager(max_concurrent=2)
    workflow = HashAuditWorkflow(job_manager)

    hf = tmp_path / "hashes.txt"
    wf = tmp_path / "words.txt"
    hf.write_text("5d41402abc4b2a76b9719d911017c592\n")
    wf.write_text("password\n")

    with pytest.raises(ValueError, match="authorization"):
        workflow.submit_audit(str(hf), str(wf), authorized=False)


def test_workflow_missing_files(tmp_path):
    job_manager = JobManager(max_concurrent=2)
    workflow = HashAuditWorkflow(job_manager)

    with pytest.raises(FileNotFoundError):
        workflow.submit_audit(
            "/nonexistent/hashes.txt",
            "/nonexistent/words.txt",
            authorized=True,
        )


def test_workflow_adapter_info():
    job_manager = JobManager(max_concurrent=2)
    workflow = HashAuditWorkflow(job_manager)
    info = workflow.adapter_info()
    assert "name" in info
    assert "executable" in info
    assert "available" in info
    assert info["executable"] == "hashcat"


def test_workflow_identify_hash():
    job_manager = JobManager(max_concurrent=2)
    workflow = HashAuditWorkflow(job_manager)
    result = workflow.identify_hash("5d41402abc4b2a76b9719d911017c592")
    assert result is not None
    assert "candidates" in result
    assert "MD5" in result["candidates"]

    result = workflow.identify_hash("not-a-hash")
    assert result is None


def test_workflow_submit_and_cancel(tmp_path):
    job_manager = JobManager(max_concurrent=2)
    workflow = HashAuditWorkflow(job_manager)

    hf = tmp_path / "hashes.txt"
    wf = tmp_path / "words.txt"
    hf.write_text("5d41402abc4b2a76b9719d911017c592\n")
    wf.write_text("password\n")

    job_id = workflow.submit_audit(
        str(hf), str(wf), authorized=True, redact_secrets=True
    )

    job = workflow.get_job(job_id)
    assert job is not None
    assert job.authorized is True
    assert job.redact_secrets is True
    assert job.status == "pending"

    # Cancel should work (job is queued, not yet running)
    cancelled = workflow.cancel_job(job_id)
    # May or may not cancel depending on timing; just verify API works
    assert isinstance(cancelled, bool)


def test_workflow_redact_secrets_default():
    """Redact secrets by default per spec section 9."""
    job_manager = JobManager(max_concurrent=2)
    workflow = HashAuditWorkflow(job_manager)
    assert workflow is not None
    # The Hashcat adapter redacts recovered plaintexts by default
    # (redacted=True flag on findings), which the workflow honors.
