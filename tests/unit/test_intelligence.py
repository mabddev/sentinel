"""Tests for the dedicated intelligence service, Tor match persistence, and opt-in enrichment."""

from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import patch

from sentinel.core.database import SCHEMA_VERSION, get_connection, init_database
from sentinel.modules.intelligence import (
    IntelligenceService,
    VirusTotalAdapter,
    classify_indicator,
    guess_indicator_type,
)


def _seed(db_path: Path) -> None:
    init_database(db_path)
    with get_connection(db_path) as conn:
        conn.execute(
            "INSERT INTO events (timestamp, source_ip, destination_ip, source, message) VALUES (?, ?, ?, ?, ?)",
            ("2026-01-01T00:00:00Z", "198.51.100.5", "192.0.2.10", "auth.log", "test"),
        )
        conn.execute(
            "INSERT INTO conversations (src_ip, dst_ip, src_port, dst_port, protocol, first_seen) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            ("198.51.100.5", "203.0.113.7", 443, 50000, "tcp", "2026-01-01T00:00:01Z"),
        )
        conn.execute(
            "INSERT INTO dns_queries (query_name, src_ip, timestamp) VALUES (?, ?, ?)",
            ("bad.example.test", "192.0.2.10", "2026-01-01T00:00:02Z"),
        )


def test_schema_v4_has_tor_matches_and_vt_cache(tmp_path):
    db = tmp_path / "sentinel.db"
    init_database(db)
    assert SCHEMA_VERSION >= 4
    with get_connection(db) as conn:
        tables = {r["name"] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    assert {"tor_matches", "vt_cache"}.issubset(tables)


def test_guess_indicator_type():
    assert guess_indicator_type("198.51.100.5") == "ip"
    assert guess_indicator_type("https://example.test/path") == "url"
    assert guess_indicator_type("a" * 64) == "hash"
    assert guess_indicator_type("bad.example.test") == "domain"


def test_service_import_and_persisted_tor_matches(tmp_path):
    db = tmp_path / "sentinel.db"
    _seed(db)

    tor_file = tmp_path / "tor.txt"
    tor_file.write_text("198.51.100.5\n# comment\ninvalid\n", encoding="utf-8")
    ioc_file = tmp_path / "iocs.csv"
    ioc_file.write_text(
        "type,value,confidence,source\n"
        "ip,198.51.100.5,high,feed\n"
        "domain,bad.example.test,medium,feed\n",
        encoding="utf-8",
    )

    svc = IntelligenceService(db)
    assert svc.import_tor_file(tor_file) == 1
    assert svc.import_ioc_file(ioc_file) == 2

    summary = svc.run_local_match()
    assert summary.ioc_matches == 3  # event IP + conversation IP + DNS domain
    assert summary.tor_matches == 2  # event IP + conversation IP

    tor_matches = svc.get_tor_matches()
    assert len(tor_matches) == 2
    assert {m["match_type"] for m in tor_matches} == {"event", "conversation"}
    assert all(m["matched_value"] == "198.51.100.5" for m in tor_matches)

    # Re-running replaces prior matches instead of duplicating them.
    assert svc.run_local_match() == summary
    assert len(svc.get_tor_matches()) == 2
    assert len(svc.get_matches()) == 3
    assert len(svc.get_indicators()) == 2
    assert len(svc.get_tor_relays()) == 1


def test_service_tor_match_references_relay_and_snapshot(tmp_path):
    db = tmp_path / "sentinel.db"
    _seed(db)
    (tmp_path / "tor.txt").write_text("198.51.100.5\n", encoding="utf-8")
    IntelligenceService(db).import_tor_file(tmp_path / "tor.txt")
    IntelligenceService(db).run_local_match()
    with get_connection(db) as conn:
        row = conn.execute("SELECT relay_id, snapshot_id FROM tor_matches LIMIT 1").fetchone()
        assert row["relay_id"] is not None
        assert row["snapshot_id"] is not None


def test_classify_indicator_safety():
    assert classify_indicator("198.51.100.5") == ("ip_addresses", "198.51.100.5")
    assert classify_indicator("bad.example.test") == ("domains", "bad.example.test")
    assert classify_indicator("a" * 64) == ("files", "a" * 64)
    assert classify_indicator("http://Example.test/A?b=c") == ("urls", "http://Example.test/A?b=c")
    assert classify_indicator("http://") is None
    assert classify_indicator("http://example.test/a b") is None
    assert classify_indicator("1.2.3.4; rm -rf /") is None


def _fake_vt_response(stats: dict):
    class _Resp:
        status = 200

        def read(self, *_args):
            return json.dumps({"data": {"attributes": {"last_analysis_stats": stats, "reputation": 0}}}).encode()

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return False

    return _Resp()


def test_virustotal_requires_consent_and_key(tmp_path, monkeypatch):
    db = tmp_path / "sentinel.db"
    init_database(db)
    monkeypatch.delenv("SENTINEL_VT_KEY", raising=False)
    vt = VirusTotalAdapter(db, min_interval=0)
    assert vt.is_available() is False

    res = vt.lookup("198.51.100.5", consent=False)
    assert res.status == "consent_required"
    res = vt.lookup("198.51.100.5", consent=True)
    assert res.status == "not_configured"


def test_virustotal_consent_cache_and_rate_limit(tmp_path, monkeypatch):
    db = tmp_path / "sentinel.db"
    init_database(db)
    monkeypatch.setenv("SENTINEL_VT_KEY", "test-api-key")
    vt = VirusTotalAdapter(db, min_interval=30)

    captured: dict = {}

    def fake_urlopen(req, timeout=None):
        captured["url"] = req.full_url
        captured["key"] = req.get_header("X-apikey")
        return _fake_vt_response({"malicious": 2, "suspicious": 1, "harmless": 50, "undetected": 20})

    with patch("sentinel.modules.intelligence.virustotal.urllib.request.urlopen", side_effect=fake_urlopen):
        res = vt.lookup("198.51.100.5", consent=True)
        assert res.status == "ok"
        assert res.data["malicious"] == 2
        assert captured["url"] == "https://www.virustotal.com/api/v3/ip_addresses/198.51.100.5"
        assert captured["key"] == "test-api-key"

        # Second call returns from local SQLite cache without any HTTP request.
        res2 = vt.lookup("198.51.100.5", consent=False)
        assert res2.status == "cached" and res2.cached is True
        assert res2.data["malicious"] == 2

        # Another indicator is rate-limited; no request is made.
        res3 = vt.lookup("203.0.113.7", consent=True)
        assert res3.status == "error" and "Rate limit" in (res3.error or "")


def test_virustotal_does_not_leak_api_key_in_db(tmp_path, monkeypatch):
    db = tmp_path / "sentinel.db"
    init_database(db)
    monkeypatch.setenv("SENTINEL_VT_KEY", "super-secret-key-123")
    vt = VirusTotalAdapter(db, min_interval=0)
    with patch(
        "sentinel.modules.intelligence.virustotal.urllib.request.urlopen",
        return_value=_fake_vt_response({"malicious": 0}),
    ):
        assert vt.lookup("bad.example.test", consent=True).status == "ok"
    with get_connection(db) as conn:
        row = conn.execute("SELECT response_json FROM vt_cache WHERE indicator = 'bad.example.test'").fetchone()
    assert "super-secret-key-123" not in row["response_json"]


def test_threat_intel_panel_tor_matches_tab(qapp, qtbot, tmp_path):
    from sentinel.gui.threat_intel_panel import ThreatIntelPanel

    db = tmp_path / "sentinel.db"
    _seed(db)
    (tmp_path / "tor.txt").write_text("198.51.100.5\n", encoding="utf-8")
    panel = ThreatIntelPanel(db)
    try:
        assert panel.import_tor_file(tmp_path / "tor.txt") == 1
        assert panel.run_local_match() == 0
        assert panel.tor_matches_table.rowCount() == 2
        panel.vt_indicator_edit.setText("198.51.100.5")
        panel._start_vt_lookup()
        assert "Consent required" in panel.vt_status.text()
    finally:
        panel.close()
        panel.deleteLater()
        qapp.processEvents()
