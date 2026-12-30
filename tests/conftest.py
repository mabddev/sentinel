"""Pytest configuration and shared fixtures for SENTINEL tests.

Provides a headless QApplication for Qt-dependent tests and temporary
directories for database/settings files so tests never touch the real
application data directory.
"""

from __future__ import annotations

import os
import tempfile
from pathlib import Path

import pytest

# Force Qt to use the offscreen platform so tests run without a display.
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")


@pytest.fixture(scope="session")
def qapp():
    """Create a single QApplication for the test session."""
    from PySide6.QtWidgets import QApplication

    app = QApplication.instance()
    if app is None:
        app = QApplication([])
    app.setApplicationName("SENTINEL")
    app.setApplicationVersion("0.6.0")
    app.setOrganizationName("SENTINEL Project")
    yield app


@pytest.fixture
def tmp_app_dir(tmp_path: Path) -> Path:
    """A temporary directory acting as the app data dir."""
    d = tmp_path / "sentinel"
    d.mkdir(parents=True)
    return d
