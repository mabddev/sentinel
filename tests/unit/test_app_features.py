"""Hosted AI providers, custom tools, saved options, detections page, and reports."""

from __future__ import annotations

import io
import json
import sys
import urllib.error
from unittest.mock import patch

import pytest

from sentinel.core import session_keys
from sentinel.core.config import ConfigService
from sentinel.core.database import get_connection, init_database
from sentinel.modules.ai.openai_provider import endpoint_problem
from sentinel.modules.ai.registry import build_default_registry as build_ai_registry
from sentinel.modules.correlation.reports import ReportExporter
from sentinel.modules.detection import DetectionService
from sentinel.modules.intelligence.virustotal import VirusTotalAdapter, hash_file

URLOPEN = "sentinel.modules.ai.http_client.urllib.request.urlopen"
VT_URLOPEN = "sentinel.modules.intelligence.virustotal.urllib.request.urlopen"


@pytest.fixture(autouse=True)
def _forget_keys():
    yield
    session_keys._keys.clear()


class Reply(io.BytesIO):
    status = 200

    def __init__(self, data):
        super().__init__(json.dumps(data).encode())


# --- AI providers ---------------------------------------------------- #
@pytest.mark.parametrize(
    "provider_id, url_part, header, reply",
    [
        ("gemini", "/v1beta/models/gemini-3.6-flash:generateContent", "X-goog-api-key",
         {"candidates": [{"content": {"parts": [{"text": "hm", "thought": True}, {"text": "hello"}]}}]}),
        ("anthropic", "/v1/messages", "X-api-key", {"stop_reason": "end_turn", "content": [{"type": "text", "text": "hello"}]}),
    ],
)
def test_hosted_provider_request(provider_id, url_part, header, reply):
    provider = build_ai_registry().get_provider(provider_id)
    session_keys.set_key(provider.config.api_key_env, "k-123")
    with patch(URLOPEN, return_value=Reply(reply)) as urlopen:
        response = provider.generate("Look at 10.1.2.3", consent=True)
    request = urlopen.call_args[0][0]
    assert response.error is None and response.text.endswith("hello")
    assert request.full_url.endswith(url_part) and "k-123" not in request.full_url
    assert "k-123" in request.get_header(header)
    assert "10.1.2.3" not in request.data.decode()


def test_hosted_provider_problems_are_reported():
    claude = build_ai_registry().get_provider("anthropic")
    assert "Provider not configured" in claude.generate("x", consent=True).error
    session_keys.set_key("ANTHROPIC_API_KEY", "k")
    with patch(URLOPEN) as urlopen:
        assert claude.generate("x", consent=False).consent_obtained is False
        urlopen.assert_not_called()
    with patch(URLOPEN, return_value=Reply({"stop_reason": "refusal", "content": []})):
        assert "declined" in claude.generate("x", consent=True).error
    body = io.BytesIO(b'{"error": {"message": "bad key"}}')
    with patch(URLOPEN, side_effect=urllib.error.HTTPError("u", 401, "no", {}, body)):
        error = claude.generate("x", consent=True).error
    assert "check the API key" in error and "bad key" in error


def test_the_user_can_add_a_provider(qapp, tmp_path):
    from sentinel.gui.ai_panel import AIAssistantPanel

    config = ConfigService(tmp_path / "settings.json")
    config.settings.ai_options = {"groq": {"base_url": "https://api.groq.com/openai/v1", "model": "m"}}  # saved by version 0.4.0
    panel = AIAssistantPanel(config=config)
    assert panel.provider_combo.findText("Groq") >= 0 and panel.provider_combo.findText("Mistral AI") < 0
    panel.add_provider("Example", "https://api.example.com/v1", "EXAMPLE_KEY")
    panel.model_combo.setEditText("big")
    panel._apply_config()
    again = AIAssistantPanel(config=config)
    provider = again._current_provider()
    assert (provider.name, provider.config.model, provider.config.api_key_env) == ("Example", "big", "EXAMPLE_KEY")
    session_keys.set_key("EXAMPLE_KEY", "k-9")
    with patch(URLOPEN, return_value=Reply({"choices": [{"message": {"content": "hello"}}]})) as urlopen:
        assert provider.generate("hi", consent=True).text.endswith("hello")
    assert urlopen.call_args[0][0].full_url == "https://api.example.com/v1/chat/completions"
    assert not provider.is_local_only()
    again.base_url_edit.setText("http://localhost:1234/v1")
    again._apply_config()
    assert provider.is_local_only()
    again._remove_provider()
    assert again.provider_combo.findText("Example") < 0 and "openai" in again._current_provider().provider_id


def test_endpoint_rules():
    assert endpoint_problem("https://api.example.com", local_only=False) is None
    assert endpoint_problem("http://localhost:1234/v1", local_only=True) is None
    assert endpoint_problem("http://api.example.com", local_only=False)
    assert endpoint_problem("https://api.example.com", local_only=True)
    assert endpoint_problem("file:///etc/passwd", local_only=False)


def test_gemini_model_list():
    gemini = build_ai_registry().get_provider("gemini")
    session_keys.set_key("GEMINI_API_KEY", "k")
    models = {"models": [
        {"name": "models/b", "supportedGenerationMethods": ["generateContent"]},
        {"name": "models/embed", "supportedGenerationMethods": ["embedContent"]},
    ]}
    with patch(URLOPEN, return_value=Reply(models)):
        assert gemini.fetch_models() == ["b"]


# --- Settings and session keys --------------------------------------- #
def test_settings_round_trip_and_bad_values(tmp_path):
    path = tmp_path / "settings.json"
    config = ConfigService(path)
    config.settings.recent_files = ["a.log"]
    config.save()
    loaded = ConfigService(path)
    loaded.load()
    assert loaded.settings.recent_files == ["a.log"]
    path.write_text(json.dumps({"recent_files": "oops", "theme": "dark", "unknown": 1}), encoding="utf-8")
    loaded.load()
    assert loaded.settings.recent_files == [] and loaded.settings.theme == "dark"


def test_session_key_is_not_in_the_environment(monkeypatch):
    import os

    monkeypatch.delenv("X_KEY", raising=False)
    session_keys.set_key("X_KEY", " v ")
    assert session_keys.get_key("X_KEY") == "v" and "X_KEY" not in os.environ


# --- VirusTotal ------------------------------------------------------ #
def test_virustotal_many_with_url_and_unknown(tmp_path):
    db = tmp_path / "s.db"
    init_database(db)
    vt = VirusTotalAdapter(db)
    vt.min_interval = 0
    session_keys.set_key(vt.api_key_env, "k")
    report = {"data": {"attributes": {
        "last_analysis_stats": {"malicious": 5}, "last_analysis_results": {"EngineA": {"category": "malicious", "result": "bad.x"}},
    }}}
    missing = urllib.error.HTTPError("u", 404, "no", {}, None)
    with patch(VT_URLOPEN, side_effect=[Reply(report), missing]) as urlopen:
        first, second = vt.lookup_many(["http://evil.test/a", "8.8.8.8"], consent=True)
    assert "/urls/aHR0cDovL2V2aWwudGVzdC9h" in urlopen.call_args_list[0][0][0].full_url
    assert first.verdict == "Malicious" and first.data["detected_by"] == {"EngineA": "bad.x"}
    assert second.status == "not_found"
    with patch(VT_URLOPEN) as urlopen:
        assert vt.lookup_many(["http://evil.test/a"], consent=True)[0].status == "cached"
        assert vt.lookup_many(["1.1.1.1"], consent=False)[0].status == "consent_required"
        urlopen.assert_not_called()


def test_hash_file(tmp_path):
    (tmp_path / "f").write_bytes(b"abc")
    assert hash_file(tmp_path / "f").startswith("ba7816bf")


# --- Detections page ------------------------------------------------- #
def test_detections_page_demo_review_export_remove(qtbot, tmp_path):
    from sentinel.gui.detections_panel import DetectionsPanel

    db = tmp_path / "s.db"
    init_database(db)
    panel = DetectionsPanel(DetectionService(db))
    qtbot.addWidget(panel)
    panel.load_demo()
    qtbot.waitUntil(lambda: not panel.current_task, timeout=20000)
    total = panel.table.rowCount()
    assert total > 3 and panel.techniques_table.rowCount() > 1
    panel.table.selectRow(0)
    assert "ATT&CK technique" in panel.detail.toPlainText()
    panel._set_status("dismissed")
    assert panel.table.rowCount() == total - 1
    panel.export_csv(tmp_path / "f.csv")
    assert len((tmp_path / "f.csv").read_text(encoding="utf-8-sig").splitlines()) >= total
    panel.load_demo()  # the same button removes it
    qtbot.waitUntil(lambda: not panel.current_task, timeout=20000)
    with get_connection(db) as conn:
        for table in ("findings", "evidence", "events"):
            assert conn.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0] == 0


def test_report_is_readable_and_escaped():
    page = ReportExporter._render_html("r", {"findings": [
        {"title": "<script>x</script>", "severity": "high\"><b>", "observed_data": {"mitre_technique": "T1110", "mitre_name": "Brute Force"}},
    ]})
    assert "<script>" not in page and "&lt;script&gt;" in page and 'high"><b>' not in page
    assert "T1110" in page and "Brute Force" in page
