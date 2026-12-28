"""Tests for the main application window."""

from __future__ import annotations

from pathlib import Path

import pytest

from sentinel.core.config import ConfigService
from sentinel.core.database import init_database
from sentinel.gui.main_window import MainWindow, NAV_ITEMS


def test_main_window_shows(qapp, tmp_path):
    db_path = tmp_path / "sentinel.db"
    init_database(db_path)

    settings_path = tmp_path / "settings.json"
    config = ConfigService(path=settings_path)
    config.load()
    config.settings.database_path = str(db_path)

    window = MainWindow(config)
    window.show()

    # The dashboard should be the initial page.
    assert window.stack.currentWidget() is window.dashboard
    assert window.windowTitle() == "SENTINEL"
    assert window.log_viewer._db_path == db_path


def test_navigation_switches_pages(qapp, tmp_path):
    db_path = tmp_path / "sentinel.db"
    init_database(db_path)

    config = ConfigService(path=tmp_path / "settings.json")
    config.load()
    config.settings.database_path = str(db_path)
    window = MainWindow(config)

    # Click through each nav item and verify the stacked widget changes.
    for index in range(window.sidebar.list.count()):
        window.sidebar.list.setCurrentRow(index)
        key = window.sidebar.current_key()
        widget = window._pages.get(key)
        assert window.stack.currentWidget() is widget


def test_nav_items_non_empty():
    assert len(NAV_ITEMS) > 0
    # Dashboard should be first.
    assert NAV_ITEMS[0] == ("Dashboard", "dashboard")
    # Settings should be last.
    assert NAV_ITEMS[-1] == ("Settings", "settings")


def test_log_viewer_filter_is_non_destructive_and_shows_destination_ip(qapp, tmp_path):
    from sentinel.core.database import get_connection
    from sentinel.gui.logs.log_viewer import LogViewer

    db_path = tmp_path / "sentinel.db"
    init_database(db_path)
    with get_connection(db_path) as conn:
        conn.execute(
            """
            INSERT INTO events (timestamp, source_ip, destination_ip, username, message)
            VALUES (?, ?, ?, ?, ?)
            """,
            ("2026-01-01T00:00:00Z", "192.0.2.10", "198.51.100.20", "alice", "login ok"),
        )
        conn.execute(
            """
            INSERT INTO events (timestamp, source_ip, destination_ip, username, message)
            VALUES (?, ?, ?, ?, ?)
            """,
            ("2026-01-01T00:01:00Z", "192.0.2.11", "198.51.100.21", "bob", "login failed"),
        )

    viewer = LogViewer(db_path)
    assert viewer.model.rowCount() == 2

    viewer.search.setText("alice")
    assert viewer.model.rowCount() == 1

    # Broadening search must restore matching rows from cache.
    viewer.search.setText("login")
    assert viewer.model.rowCount() == 2

    viewer.search.setText("alice")
    detail = viewer._format_detail(viewer.model.row_at(0))
    assert "Destination IP: 198.51.100.20" in detail
