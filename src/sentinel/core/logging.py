"""Structured application logging for SENTINEL.

Configures stdlib ``logging`` with console and rotating file handlers.  Logs are
written to the application data directory (never telemetry, never uploaded).
The format is human-readable and includes timestamp, level, logger name, and
message so it can be parsed if needed.
"""

from __future__ import annotations

import logging
import logging.handlers
import os
import sys
from pathlib import Path
from typing import Optional

# Default format: %(asctime)s %(levelname)s %(name)s: %(message)s
DEFAULT_FORMAT = "%(asctime)s | %(levelname)-8s | %(name)s | %(message)s"
DATE_FORMAT = "%Y-%m-%dT%H:%M:%S"

LOGGER_NAME = "sentinel"


def get_log_dir() -> Path:
    """Return the directory used for application log files.

    Uses the platform-appropriate application data location so logs live
    outside the replaceable application installation directory.
    """
    # Lazily import PySide6 only when needed so this module can be imported
    # in test contexts without a display.
    try:  # pragma: no cover - depends on Qt availability
        from PySide6.QtCore import QStandardPaths

        base = QStandardPaths.writableLocation(
            QStandardPaths.AppLocalDataLocation
        )
        if base:
            return Path(base) / "logs"
    except Exception:
        pass
    # Fallback: a .sentinel directory next to the user's home.
    return Path.home() / ".sentinel" / "logs"


def setup_logging(
    *,
    log_dir: Optional[Path] = None,
    level: int = logging.INFO,
    console: bool = True,
    max_bytes: int = 1_000_000,
    backup_count: int = 3,
) -> logging.Logger:
    """Configure and return the root ``sentinel`` logger.

    Parameters
    ----------
    log_dir:
        Directory for the rotating log file.  Defaults to the app data
        logs directory.
    level:
        Logging level for the root logger and handlers.
    console:
        Whether to also emit log records to stdout.
    max_bytes:
        Maximum size of a single log file before rotation.
    backup_count:
        Number of rotated log files to keep.

    Returns
    -------
    logging.Logger
        The configured ``sentinel`` logger.
    """
    logger = logging.getLogger(LOGGER_NAME)
    logger.setLevel(level)

    # Reconfigure cleanly if setup_logging is called more than once (e.g. once
    # for console setup during bootstrap, then again after settings load).  This
    # prevents handler accumulation and cross-test log-dir contamination.
    for handler in list(logger.handlers):
        logger.removeHandler(handler)
        handler.close()

    formatter = logging.Formatter(fmt=DEFAULT_FORMAT, datefmt=DATE_FORMAT)

    if console and sys.stdout is not None:  # None when started without a terminal
        stream_handler = logging.StreamHandler(sys.stdout)
        stream_handler.setLevel(level)
        stream_handler.setFormatter(formatter)
        logger.addHandler(stream_handler)

    if log_dir is None:
        log_dir = get_log_dir()
    log_dir.mkdir(parents=True, exist_ok=True)
    log_file = log_dir / "sentinel.log"

    file_handler = logging.handlers.RotatingFileHandler(
        log_file, maxBytes=max_bytes, backupCount=backup_count, encoding="utf-8"
    )
    file_handler.setLevel(level)
    file_handler.setFormatter(formatter)
    logger.addHandler(file_handler)

    logger.debug("Logging initialized (dir=%s, level=%s)", log_dir, logging.getLevelName(level))
    return logger


def get_logger(name: str) -> logging.Logger:
    """Return a child logger for the given module name.

    If ``name`` is already rooted at ``sentinel`` it is used as-is; otherwise
    it is prefixed with ``sentinel.``.

    Example::

        log = get_logger(__name__)
        log.info("Starting parser registry")
    """
    if name == LOGGER_NAME or name.startswith(LOGGER_NAME + "."):
        return logging.getLogger(name)
    return logging.getLogger(f"{LOGGER_NAME}.{name}")
