"""Tests for the main application window."""

from __future__ import annotations

from pathlib import Path

import pytest

from sentinel.core.config import ConfigService
from sentinel.core.database import init_database
from sentinel.gui.main_window import MainWindow, NAV_ITEMS


def _cleanup(qapp, widget) -> None:
    widget.close()
    widget.deleteLater()
    qapp.processEvents()


def test_main_window_shows(qapp, tmp_path):
    db_path = tmp_path / "sentinel.db"
    init_database(db_path)

    settings_path = tmp_path / "settings.json"
    config = ConfigService(path=settings_path)
    config.load()
    config.settings.database_path = str(db_path)

    window = MainWindow(config)
    try:
        window.show()
        # The dashboard should be the initial page.
        assert window.stack.currentWidget() is window.dashboard
        assert window.windowTitle() == "SENTINEL"
        assert window.log_viewer._db_path == db_path
    finally:
        _cleanup(qapp, window)


def test_navigation_switches_pages(qapp, tmp_path):
    db_path = tmp_path / "sentinel.db"
    init_database(db_path)

    config = ConfigService(path=tmp_path / "settings.json")
    config.load()
    config.settings.database_path = str(db_path)
    window = MainWindow(config)
    try:
        # Click through each nav item and verify the stacked widget changes.
        for index in range(window.sidebar.list.count()):
            window.sidebar.list.setCurrentRow(index)
            key = window.sidebar.current_key()
            widget = window._pages.get(key)
            assert window.stack.currentWidget() is widget
    finally:
        _cleanup(qapp, window)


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
    try:
        assert viewer.model.rowCount() == 2

        viewer.search.setText("alice")
        assert viewer.model.rowCount() == 1

        # Broadening search must restore matching rows from cache.
        viewer.search.setText("login")
        assert viewer.model.rowCount() == 2

        viewer.search.setText("alice")
        detail = viewer._format_detail(viewer.model.row_at(0))
        assert "Destination IP: 198.51.100.20" in detail
    finally:
        _cleanup(qapp, viewer)


def test_all_nav_pages_are_real_modules(qapp, tmp_path):
    from sentinel.gui.ai_panel import AIAssistantPanel
    from sentinel.gui.config_builder_panel import ConfigBuilderPanel
    from sentinel.gui.dashboard import Dashboard
    from sentinel.gui.detections_panel import DetectionsPanel
    from sentinel.gui.investigations_panel import InvestigationsPanel
    from sentinel.gui.logs.log_viewer import LogViewer
    from sentinel.gui.monitor_panel import MonitorPanel
    from sentinel.gui.network_panel import NetworkPanel
    from sentinel.gui.settings import SettingsPanel
    from sentinel.gui.threat_intel_panel import ThreatIntelPanel
    from sentinel.gui.tool_center_panel import ToolCenterPanel

    db_path = tmp_path / "sentinel.db"
    init_database(db_path)
    config = ConfigService(path=tmp_path / "settings.json")
    config.load()
    config.settings.database_path = str(db_path)
    window = MainWindow(config)
    try:
        expected = {
            "dashboard": Dashboard,
            "detections": DetectionsPanel,
            "investigations": InvestigationsPanel,
            "monitor": MonitorPanel,
            "logs": LogViewer,
            "network": NetworkPanel,
            "intelligence": ThreatIntelPanel,
            "config": ConfigBuilderPanel,
            "tools": ToolCenterPanel,
            "ai": AIAssistantPanel,
            "settings": SettingsPanel,
        }
        for key, cls in expected.items():
            assert isinstance(window._pages[key], cls)
    finally:
        _cleanup(qapp, window)


def test_config_builder_panel_preview_and_diff(qapp, tmp_path):
    from sentinel.gui.config_builder_panel import ConfigBuilderPanel

    panel = ConfigBuilderPanel()
    try:
        generated = panel.generate_preview()
        assert generated.validation.valid is True
        assert "DEFAULT_INPUT_POLICY" in panel.preview_edit.toPlainText()

        old = tmp_path / "ufw.conf"
        old.write_text("OLD LINE\n", encoding="utf-8")
        panel.existing_path_edit.setText(str(old))
        diff = panel.compute_diff()
        assert "OLD LINE" in diff
    finally:
        _cleanup(qapp, panel)


def test_text_search_finds_indicators_and_hash_formats(qapp, tmp_path):
    from sentinel.gui.threat_intel_panel import ThreatIntelPanel

    init_database(tmp_path / "sentinel.db")
    panel = ThreatIntelPanel(tmp_path / "sentinel.db")
    try:
        panel.text_edit.setPlainText("GET https://bad.example/x from 8.8.8.8\nbob:5d41402abc4b2a76b9719d911017c592\nnot-a-hash 999.1.1.1")
        assert panel.search_text() == 3
        rows = [[panel.text_table.item(r, c).text() for c in range(3)] for r in range(3)]
        assert rows[0] == ["Address", "8.8.8.8", "Public"] and rows[1][:2] == ["Domain", "bad.example"]
        assert rows[2] == ["Hash", "5d41402abc4b2a76b9719d911017c592", "Could be MD5, MD4, NTLM"]
    finally:
        _cleanup(qapp, panel)


def test_threat_intel_panel_import_and_match(qapp, tmp_path):
    from sentinel.core.database import get_connection
    from sentinel.gui.threat_intel_panel import ThreatIntelPanel

    db_path = tmp_path / "sentinel.db"
    init_database(db_path)
    with get_connection(db_path) as conn:
        conn.execute(
            "INSERT INTO events (timestamp, source_ip, source, message) VALUES (?, ?, ?, ?)",
            ("2026-01-01T00:00:00Z", "198.51.100.5", "auth.log", "test"),
        )

    tor_file = tmp_path / "tor.txt"
    tor_file.write_text("198.51.100.5\n# comment\ninvalid\n", encoding="utf-8")
    ioc_file = tmp_path / "iocs.csv"
    ioc_file.write_text("type,value,confidence,source\nip,198.51.100.5,high,feed\n", encoding="utf-8")

    panel = ThreatIntelPanel(db_path)
    try:
        assert panel.import_tor_file(tor_file) == 1
        assert panel.import_ioc_file(ioc_file) == 1
        assert panel.run_local_match() == 1
        lists = {panel.matches_table.item(r, 1).text() for r in range(panel.matches_table.rowCount())}
        assert lists == {"Threat list", "Tor list"} and panel.entries_table.rowCount() == 2
    finally:
        _cleanup(qapp, panel)


def test_ai_panel_enforces_consent(qapp, qtbot):
    from sentinel.gui.ai_panel import AIAssistantPanel

    panel = AIAssistantPanel()
    try:
        panel.prompt_edit.setPlainText("Explain event 4625")
        panel.consent_cb.setChecked(False)
        panel._send_prompt()
        assert "Consent required" in panel.response_edit.toPlainText()

        panel.consent_cb.setChecked(True)
        panel._send_prompt()
        qtbot.waitUntil(
            lambda: "Provider not configured" in panel.response_edit.toPlainText(),
            timeout=5000,
        )
    finally:
        _cleanup(qapp, panel)
