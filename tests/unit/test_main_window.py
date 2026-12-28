"""Tests for the main application window."""

from __future__ import annotations

from pathlib import Path

import pytest

from sentinel.core.config import ConfigService
from sentinel.gui.main_window import MainWindow, NAV_ITEMS


def test_main_window_shows(qapp, tmp_path):
    settings_path = tmp_path / "settings.json"
    config = ConfigService(path=settings_path)
    config.load()

    window = MainWindow(config)
    window.show()

    # The dashboard should be the initial page.
    assert window.stack.currentWidget() is window.dashboard
    assert window.windowTitle() == "SENTINEL"


def test_navigation_switches_pages(qapp, tmp_path):
    config = ConfigService(path=tmp_path / "settings.json")
    config.load()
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
