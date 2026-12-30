"""Background job manager for SENTINEL.

Provides an off-GUI-thread execution abstraction so parsing, database scans,
subprocess waits, network requests, and large file operations never block the
Qt event thread.

Jobs are executed on a :class:`QThreadPool` with bounded concurrency.  Each job
carries a status (queued/running/completed/failed/cancelled), a progress
fraction, a result, and an error.  Callers can observe progress and completion
through Qt signals, and request cancellation.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Callable, Optional

from PySide6.QtCore import QObject, QRunnable, QThreadPool, Signal, Slot

from sentinel.core.errors import explain_error
from sentinel.core.logging import get_logger

log = get_logger(__name__)

MAX_REMEMBERED = 200


class JobStatus(Enum):
    QUEUED = "queued"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"


@dataclass
class Job:
    """A single unit of background work."""

    id: str = field(default_factory=lambda: uuid.uuid4().hex)
    fn: Optional[Callable[..., Any]] = None
    args: tuple = field(default_factory=tuple)
    kwargs: dict = field(default_factory=dict)
    status: JobStatus = JobStatus.QUEUED
    progress: float = 0.0  # 0.0 .. 1.0
    result: Any = None
    error: Optional[Exception] = None
    cancellable: bool = True

    def mark_running(self) -> None:
        self.status = JobStatus.RUNNING
        self.progress = 0.0

    def mark_completed(self, result: Any = None) -> None:
        self.status = JobStatus.COMPLETED
        self.progress = 1.0
        self.result = result

    def mark_failed(self, error: Exception) -> None:
        self.status = JobStatus.FAILED
        self.error = error

    def mark_cancelled(self) -> None:
        self.status = JobStatus.CANCELLED


class _JobRunnable(QRunnable):
    """Wraps a :class:`Job` as a QRunnable for the thread pool."""

    def __init__(self, job: Job, manager: "JobManager"):
        super().__init__()
        self._job = job
        self._manager = manager
        self.setAutoDelete(True)

    @Slot()
    def run(self) -> None:
        job = self._job
        # Check cancellation before starting.
        if self._manager.is_cancelled(job.id):
            job.mark_cancelled()
            self._manager._job_finished(job)
            return

        job.mark_running()
        self._manager._job_started(job)

        try:
            # Inject a cancel-check callable as ``cancel`` kwarg when the
            # job function accepts it, so long-running jobs can abort early.
            kwargs = dict(job.kwargs)
            if "cancel" not in kwargs:
                import inspect

                try:
                    sig = inspect.signature(job.fn)
                    if "cancel" in sig.parameters:
                        kwargs["cancel"] = lambda: self._manager.is_cancelled(job.id)
                except (ValueError, TypeError):
                    pass

            result = job.fn(*job.args, **kwargs)
            if not self._manager.is_cancelled(job.id):
                job.mark_completed(result)
            else:
                job.mark_cancelled()
        except Exception as exc:  # pragma: no cover - job errors are surfaced
            if self._manager.is_cancelled(job.id):
                job.mark_cancelled()
            else:
                log.exception("Job %s failed", job.id)
                job.mark_failed(exc)
        finally:
            self._manager._job_finished(job)


class JobManager(QObject):
    """Manages background jobs with bounded concurrency and cancellation.

    Signals
    -------
    job_started(str)
        Emitted when a job begins running.
    job_progress(str, float)
        Emitted with a job id and progress fraction (0..1).
    job_completed(str, object)
        Emitted when a job finishes successfully with its result.
    job_failed(str, str)
        Emitted when a job fails with its error message.
    job_cancelled(str)
        Emitted when a job is cancelled.
    """

    job_started = Signal(str)
    job_progress = Signal(str, float)
    job_completed = Signal(str, object)
    job_failed = Signal(str, str)
    job_cancelled = Signal(str)

    def __init__(self, max_concurrent: int = 4, parent: QObject | None = None):
        super().__init__(parent)
        self._pool = QThreadPool(self)
        self._pool.setMaxThreadCount(max_concurrent)
        self._jobs: dict[str, Job] = {}
        self._cancelled: set[str] = set()

    # ------------------------------------------------------------------ #
    # Submission
    # ------------------------------------------------------------------ #
    def submit(
        self,
        fn: Callable[..., Any],
        *args,
        job_id: Optional[str] = None,
        cancellable: bool = True,
        **kwargs,
    ) -> str:
        """Submit a function for background execution.

        Returns the job id so callers can track progress or request
        cancellation.
        """
        jid = job_id or uuid.uuid4().hex
        job = Job(id=jid, fn=fn, args=args, kwargs=kwargs, cancellable=cancellable)
        self._jobs[jid] = job
        if len(self._jobs) > MAX_REMEMBERED:  # live monitoring submits jobs all day
            for old in [k for k, j in self._jobs.items() if j.status not in (JobStatus.QUEUED, JobStatus.RUNNING)][:100]:
                del self._jobs[old]
        self._jobs[jid].status = JobStatus.QUEUED
        log.debug("Submitted job %s (%s)", jid, getattr(job.fn, "__name__", job.fn))
        runnable = _JobRunnable(job, self)
        self._pool.start(runnable)
        return jid

    # ------------------------------------------------------------------ #
    # Query / cancellation
    # ------------------------------------------------------------------ #
    def get_job(self, job_id: str) -> Optional[Job]:
        return self._jobs.get(job_id)

    def is_cancelled(self, job_id: str) -> bool:
        return job_id in self._cancelled

    def cancel(self, job_id: str) -> bool:
        """Request cancellation of a job.

        Returns True if the job existed and was cancellable.  Actual
        termination is cooperative: the job function must check the cancel
        callable (injected as the ``cancel`` kwarg) and exit early.
        """
        job = self._jobs.get(job_id)
        if job is None:
            return False
        if not job.cancellable:
            return False
        self._cancelled.add(job_id)
        if job.status == JobStatus.QUEUED:
            job.mark_cancelled()
            self.job_cancelled.emit(job_id)
            log.debug("Cancelled queued job %s", job_id)
        return True

    def cancel_all(self) -> None:
        """Ask every job to stop, because the app closes."""
        self._cancelled.update(self._jobs)

    def active_count(self) -> int:
        return self._pool.activeThreadCount()

    # ------------------------------------------------------------------ #
    # Internal callbacks
    # ------------------------------------------------------------------ #
    def _job_started(self, job: Job) -> None:
        self.job_started.emit(job.id)

    def _job_finished(self, job: Job) -> None:
        try:
            self._report(job)
        except RuntimeError:  # the window is already gone
            log.debug("Job %s ended after the app was closed", job.id)

    def _report(self, job: Job) -> None:
        if job.status == JobStatus.COMPLETED:
            self.job_completed.emit(job.id, job.result)
        elif job.status == JobStatus.FAILED:
            msg = explain_error(job.error) if isinstance(job.error, BaseException) else str(job.error or "unknown error")
            self.job_failed.emit(job.id, msg)
        elif job.status == JobStatus.CANCELLED:
            self.job_cancelled.emit(job.id)
        self._cancelled.discard(job.id)
