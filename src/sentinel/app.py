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

APP_NAME, ORGANIZATION = "SENTINEL", "SENTINEL Project"


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="sentinel",
        description=(
            "Desktop cybersecurity analysis, investigation, "
            "and configuration platform."
        ),
    )
    parser.add_argument(
        "-V",
        "--version",
        action="version",
        version=f"SENTINEL {__version__}",
    )
    parser.add_argument("--check", action="store_true", help="test that this installation works, without showing or saving anything")
    parser.add_argument("--check-computer", action="store_true", help="look for signs of an attack on this computer, without a window; use sudo to include all logs")
    parser.add_argument("--report", metavar="FILE.html", default="", help="with --check-computer: also write a report")
    parser.add_argument("--no-lookups", action="store_true", help="with --check-computer: do not ask Team Cymru about the hashes of unknown programs")
    parser.add_argument("--remember-clean", action="store_true", help="with --check-computer: report changes since now from the next check on")
    return parser


def _check_computer(report: str, clean: bool, online: bool) -> int:
    """Check this computer without a window, for servers.  Returns 1 if something serious was found."""
    from PySide6.QtCore import QCoreApplication

    from sentinel.core.config import ConfigService
    from sentinel.core.database import default_db_path, get_connection, init_database
    from sentinel.modules.detection import DetectionService
    from sentinel.modules.host.check import check_computer, remember_clean

    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(errors="replace")  # a name in another alphabet must not stop the check
    QCoreApplication.setApplicationName(APP_NAME)  # with these names, the window's settings and database are used
    QCoreApplication.setOrganizationName(ORGANIZATION)
    settings = ConfigService().load()
    db_path = Path(settings.database_path) if settings.database_path else default_db_path()
    init_database(db_path)
    print("Checking this computer. Nothing is changed.", flush=True)
    result = check_computer(
        DetectionService(db_path, sensitivity=settings.detection_sensitivity), db_path.parent / "checks", online=online and settings.look_up_hashes
    )
    order = ("critical", "high", "medium", "low", "info")
    for finding in sorted(result.findings, key=lambda f: order.index(f["severity"])):
        if finding["severity"] in order[:3] and finding["status"] != "dismissed":
            print(f"{finding['severity'].upper():9}{finding['title']}  ({Path(finding['source_file']).name})")
    print(result.summary())
    for note in result.notes:
        print(f"Note: {note}")
    if report:
        from sentinel.modules import evidence
        from sentinel.modules.correlation.report_data import load_findings, report_data
        from sentinel.modules.correlation.reports import ReportExporter

        wanted = {f["finding_id"] for f in result.findings}
        with get_connection(db_path) as conn:
            findings = [f for f in load_findings(conn) if f.finding_id in wanted]
            data = report_data(findings, evidence.evidence_files(conn), evidence.activity(conn))
        target = Path(report)
        print(f"Report: {ReportExporter(target.resolve().parent).export_html(data, target.stem)}")
    if clean and result.snapshot:
        remember_clean(db_path.parent / "checks", result.snapshot)
        print("Remembered as the clean state. The next check reports what has changed.")
    return 1 if result.serious else 0


def _check() -> int:
    """Open every page and scan the demo evidence with a temporary database."""
    import shutil
    import tempfile

    from PySide6.QtWidgets import QApplication

    from sentinel.core.config import ConfigService
    from sentinel.core.database import init_database
    from sentinel.gui.main_window import MainWindow
    from sentinel.modules.detection import DetectionService
    from sentinel.modules.detection.demo import write_demo_evidence
    from sentinel.modules.logs.importer import LogImporter
    from sentinel.modules.logs.preset import build_default_registry

    _app = QApplication([sys.argv[0], "-platform", "offscreen"])
    folder = tempfile.mkdtemp()
    try:
        db_path = Path(folder) / "check.db"
        init_database(db_path)
        config = ConfigService(Path(folder) / "settings.json")
        config.settings.database_path = str(db_path)
        logs, _capture = write_demo_evidence(Path(folder) / "demo")
        for path in logs:
            LogImporter(build_default_registry(), db_path).import_file(path)
        found = DetectionService(db_path).scan_all()
        window = MainWindow(config)
        for key in window.pages():
            window.show_page(key)
        window.grab()
        window.close()
    finally:
        shutil.rmtree(folder, ignore_errors=True)
    if sys.version_info >= (3, 10):
        import evtx  # noqa: F401
    return 0 if found else 1


def main(argv: list[str] | None = None) -> int:
    """Run the SENTINEL application.

    Returns the Qt application exit code.
    """
    args_in = sys.argv[1:] if argv is None else argv
    _parser = _build_parser()
    known, qt_args = _parser.parse_known_args(args_in)
    if known.check:
        return _check()
    if known.check_computer:
        return _check_computer(known.report, known.remember_clean, not known.no_lookups)

    if sys.platform == "win32":
        # Without its own ID the taskbar shows Python's icon and name.
        import ctypes

        ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID("SENTINEL.Desktop")

    from PySide6.QtGui import QIcon
    from PySide6.QtWidgets import QApplication

    from sentinel.core.config import ConfigService
    from sentinel.core.database import default_db_path, init_database
    from sentinel.core.job_manager import JobManager
    from sentinel.core.logging import get_logger, setup_logging
    from sentinel.gui.main_window import MainWindow
    from sentinel.modules.logs.importer import discard_unfinished

    # 1. Qt application first — QStandardPaths needs the application name
    #    set before it can return consistent app-specific data directories.
    app = QApplication([sys.argv[0], *qt_args])
    app.setApplicationName(APP_NAME)
    app.setApplicationVersion(__version__)
    app.setOrganizationName(ORGANIZATION)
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
        discard_unfinished(db_path or default_db_path())
        log.info("Database initialized")
    except Exception:
        log.exception("Failed to initialize database; continuing without persistent storage")

    # 5. Main window + background job manager.
    job_manager = JobManager(max_concurrent=config.settings.max_concurrent_jobs)
    window = MainWindow(config, job_manager=job_manager)
    job_manager.setParent(window)
    window.show()
    window.start_online_updates()

    log.info("SENTINEL shell is ready")
    return app.exec()


if __name__ == "__main__":
    sys.exit(main())
