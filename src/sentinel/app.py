"""Application entrypoint for SENTINEL.

Bootstraps core services (logging, settings, database, job manager, event bus)
and shows the main window.  Performs no system changes and requires no
optional cybersecurity tools to start.
"""

from __future__ import annotations

import sys

from PySide6.QtWidgets import QApplication

from sentinel.core.config import ConfigService
from sentinel.core.database import init_database
from sentinel.core.job_manager import JobManager
from sentinel.core.logging import setup_logging
from sentinel.gui.main_window import MainWindow


def main() -> int:
    """Run the SENTINEL application.

    Returns the Qt application exit code.
    """
    # 1. Structured logging (console + rotating file).  Bootstrap with INFO;
    # reconfigure to the persisted level after settings load.
    import logging
    setup_logging(level=logging.INFO)
    from sentinel.core.logging import get_logger
    log = get_logger(__name__)

    log.info("Starting SENTINEL v0.1.0")

    # 2. Settings (defaults first, then persisted values).
    config = ConfigService()
    config.load()

    # Reconfigure logging to honor the persisted log level.
    import logging
    level = getattr(logging, config.settings.log_level.upper(), logging.INFO)
    setup_logging(level=level)
    log = get_logger(__name__)
    log.info("Settings loaded: low_resource_mode=%s, max_jobs=%s",
             config.settings.low_resource_mode, config.settings.max_concurrent_jobs)

    # 3. Database initialization + migrations.
    db_path = None
    if config.settings.database_path:
        from pathlib import Path
        db_path = Path(config.settings.database_path)
    try:
        init_database(db_path)
        log.info("Database initialized")
    except Exception:
        log.exception("Failed to initialize database; continuing without persistent storage")

    # 4. Qt application + main window.
    app = QApplication(sys.argv)
    app.setApplicationName("SENTINEL")
    app.setApplicationVersion("0.1.0")
    app.setOrganizationName("SENTINEL Project")

    # Low-resource mode: reduce UI effects if requested.
    if config.settings.low_resource_mode:
        log.info("Low-resource mode enabled")

    # Bounded job manager based on settings.
    job_manager = JobManager(max_concurrent=config.settings.max_concurrent_jobs)

    window = MainWindow(config)
    window.show()

    log.info("SENTINEL shell is ready")
    return app.exec()


if __name__ == "__main__":
    sys.exit(main())
