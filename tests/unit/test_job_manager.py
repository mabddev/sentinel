"""Tests for the background job manager."""

from __future__ import annotations

import time
from pathlib import Path

import pytest

from sentinel.core.job_manager import JobManager, JobStatus


def test_submit_and_complete(qapp, tmp_path):
    manager = JobManager(max_concurrent=2)

    results = {}

    def work(x):
        results["value"] = x * 2
        return results["value"]

    job_id = manager.submit(work, 21)
    # Process events until the job completes.
    from PySide6.QtCore import QCoreApplication

    deadline = time.time() + 5
    while time.time() < deadline:
        QCoreApplication.processEvents()
        job = manager.get_job(job_id)
        if job and job.status == JobStatus.COMPLETED:
            break
    else:
        pytest.fail("job did not complete in time")

    job = manager.get_job(job_id)
    assert job.status == JobStatus.COMPLETED
    assert job.result == 42


def test_submit_with_failure(qapp):
    manager = JobManager(max_concurrent=2)

    def boom():
        raise RuntimeError("kaboom")

    job_id = manager.submit(boom)

    from PySide6.QtCore import QCoreApplication

    deadline = time.time() + 5
    while time.time() < deadline:
        QCoreApplication.processEvents()
        job = manager.get_job(job_id)
        if job and job.status == JobStatus.FAILED:
            break
    else:
        pytest.fail("job did not fail in time")

    job = manager.get_job(job_id)
    assert job.status == JobStatus.FAILED
    assert isinstance(job.error, RuntimeError)
    assert str(job.error) == "kaboom"


def test_cancel_queued_job(qapp):
    manager = JobManager(max_concurrent=1)

    cancelled_flag = {}

    def cooperative(cancel):
        # A long-running job that honors the injected cancel callable.
        for _ in range(50):
            if cancel():
                return "cancelled"
            time.sleep(0.01)
        return "done"

    job_id = manager.submit(cooperative)
    # Give it a moment to start running.
    from PySide6.QtCore import QCoreApplication

    deadline = time.time() + 5
    while time.time() < deadline:
        QCoreApplication.processEvents()
        job = manager.get_job(job_id)
        if job and job.status == JobStatus.RUNNING:
            break

    assert manager.cancel(job_id) is True

    # Wait for the cooperative job to observe cancellation and finish.
    deadline = time.time() + 5
    while time.time() < deadline:
        QCoreApplication.processEvents()
        job = manager.get_job(job_id)
        if job and job.status in (JobStatus.CANCELLED, JobStatus.COMPLETED):
            cancelled_flag["status"] = job.status
            break

    assert cancelled_flag.get("status") == JobStatus.CANCELLED


def test_active_count(qapp):
    manager = JobManager(max_concurrent=3)
    assert manager.active_count() == 0
