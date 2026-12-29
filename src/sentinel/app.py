"""Application entrypoint for SENTINEL.

Bootstraps core services (logging, settings, database, job manager, event bus)
and shows the main window.  Performs no system changes and requires no
optional cybersecurity tools to start.
"""

from __future__ import annotations

import argparse
import logging
import sys
from pathlib import Path

from sentinel import __version__


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="sentinel",
        description=(
            "Offline-first desktop cybersecurity analysis, investigation, "
            "and configuration platform."
        ),
    )
    parser.add_argument(
        "-V",
        "--version",
        action="version",
        version=f"SENTINEL {__version__}",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    """Run the SENTINEL application.

    Returns the Qt application exit code.
    """
    args_in = sys.argv[1:] if argv is None else argv
    _parser = _build_parser()
    _known, qt_args = _parser.parse_known_args(args_in)

    if sys.platform == "win32":
        # Without its own ID the taskbar shows Python's icon and name.
        import ctypes

        ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID("SENTINEL.Desktop")

    from PySide6.QtGui import QIcon
    from PySide6.QtWidgets import QApplication

    from sentinel.core.config import ConfigService
    from sentinel.core.database import init_database
    from sentinel.core.job_manager import JobManager
    from sentinel.core.logging import get_logger, setup_logging
    from sentinel.gui.main_window import MainWindow

    # 1. Qt application first — QStandardPaths needs the application name
    #    set before it can return consistent app-specific data directories.
    app = QApplication([sys.argv[0], *qt_args])
    app.setApplicationName("SENTINEL")
    app.setApplicationVersion(__version__)
    app.setOrganizationName("SENTINEL Project")
    app.setWindowIcon(QIcon(str(Path(__file__).parent / "gui" / "assets" / "sentinel.ico")))

    # 2. Structured logging (console + rotating file).
    setup_logging(level=logging.INFO)
    log = get_logger(__name__)
    log.info("Starting SENTINEL v%s", __version__)

    # 3. Settings (defaults first, then persisted values).
    config = ConfigService()
    config.load()

    # Reconfigure logging to honor the persisted log level.
    level = getattr(logging, config.settings.log_level.upper(), logging.INFO)
    setup_logging(level=level)
    log = get_logger(__name__)
    log.info(
        "Settings loaded: low_resource_mode=%s, max_jobs=%s",
        config.settings.low_resource_mode,
        config.settings.max_concurrent_jobs,
    )

    # 4. Database initialization + migrations.
    db_path = Path(config.settings.database_path) if config.settings.database_path else None
    try:
        init_database(db_path)
        log.info("Database initialized")
    except Exception:
        log.exception("Failed to initialize database; continuing without persistent storage")

    # 5. Main window + background job manager.
    job_manager = JobManager(max_concurrent=config.settings.max_concurrent_jobs)
    window = MainWindow(config, job_manager=job_manager)
    job_manager.setParent(window)
    window.show()

    log.info("SENTINEL shell is ready")
    return app.exec()


if __name__ == "__main__":
    sys.exit(main())
