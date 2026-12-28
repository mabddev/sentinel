"""Core services package for SENTINEL.

Provides the application backbone: structured logging, SQLite storage with
migrations, a background job manager, an in-process event bus, and the
settings/configuration service.
"""

from sentinel.core.logging import setup_logging, get_logger
from sentinel.core.database import init_database, get_connection
from sentinel.core.job_manager import JobManager, Job, JobStatus
from sentinel.core.event_bus import EventBus
from sentinel.core.config import ConfigService

__all__ = [
    "setup_logging",
    "get_logger",
    "init_database",
    "get_connection",
    "JobManager",
    "Job",
    "JobStatus",
    "EventBus",
    "ConfigService",
]
