"""Tests for the structured logging module."""

from __future__ import annotations

import logging
import tempfile
from pathlib import Path

import pytest

from sentinel.core.logging import get_logger, setup_logging


def test_setup_logging_returns_logger():
    logger = setup_logging(console=False, log_dir=Path(tempfile.mkdtemp()))
    assert isinstance(logger, logging.Logger)
    assert logger.name == "sentinel"


def test_setup_logging_is_idempotent():
    d = Path(tempfile.mkdtemp())
    setup_logging(console=False, log_dir=d, level=logging.DEBUG)
    setup_logging(console=False, log_dir=d, level=logging.INFO)
    logger = logging.getLogger("sentinel")
    # Handlers should not be duplicated across reconfiguration calls.
    assert len(logger.handlers) == 1  # file handler only (console=False)


def test_get_logger_returns_child_logger():
    setup_logging(console=False, log_dir=Path(tempfile.mkdtemp()))
    logger = get_logger("sentinel.core.database")
    assert logger.name == "sentinel.core.database"


def test_log_file_created():
    d = Path(tempfile.mkdtemp())
    setup_logging(console=False, log_dir=d, level=logging.INFO)
    logger = get_logger("test")
    logger.info("hello world")
    # Force flush of handlers.
    for h in logging.getLogger("sentinel").handlers:
        h.flush()
    log_files = list(d.glob("*.log"))
    assert len(log_files) >= 1
    content = log_files[0].read_text(encoding="utf-8")
    assert "hello world" in content

