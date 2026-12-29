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
from sentinel.modules.adapters.custom_adapter import CustomAdapter, split_arguments, validate_definition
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
        ("groq", "/openai/v1/chat/completions", "Authorization", {"choices": [{"message": {"content": "hello"}}]}),
        ("mistral", "/v1/chat/completions", "Authorization", {"choices": [{"message": {"content": "hello"}}]}),
        ("deepseek", "/chat/completions", "Authorization", {"choices": [{"message": {"content": "hello"}}]}),
        ("openrouter", "/api/v1/chat/completions", "Authorization", {"choices": [{"message": {"content": "hello"}}]}),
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
    config.settings.tool_options = {"nmap": {"timeout": 9}}
    config.save()
    loaded = ConfigService(path)
    loaded.load()
    assert loaded.settings.recent_files == ["a.log"] and loaded.settings.tool_options["nmap"]["timeout"] == 9
    path.write_text(json.dumps({"custom_tools": "oops", "theme": "dark", "unknown": 1}), encoding="utf-8")
    loaded.load()
    assert loaded.settings.custom_tools == [] and loaded.settings.theme == "dark"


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


# --- Custom tools ---------------------------------------------------- #
def test_custom_tool_runs_without_adding_arguments(tmp_path):
    script = tmp_path / "echo.py"
    script.write_text("import sys\nfor a in sys.argv[1:]: print('ARG', a)\n", encoding="utf-8")
    tool = CustomAdapter({
        "name": "Echo", "executable": sys.executable, "arguments": f'"{script}" --name={{word}} {{file}}', "pattern": "ARG",
    })
    config = {"word": "two words; rm -rf", "file": str(script), "authorized": True, "extra_args": ["-v"]}
    assert tool.validate_config(config) == []
    result = tool.run(config, timeout=30)
    assert [f["observed_data"]["line"] for f in result.findings] == [
        "ARG --name=two words; rm -rf", f"ARG {script}", "ARG -v",
    ]
    assert tool.validate_config({**config, "file": "missing"})
    assert tool.validate_config({**config, "authorized": False})


def test_custom_tool_definitions():
    assert split_arguments(r'-f "C:\a b\c" x') == ["-f", r"C:\a b\c", "x"]
    assert validate_definition({"name": "", "executable": "x", "arguments": '"', "pattern": "("})
    option = CustomAdapter({"name": "T", "executable": "x", "arguments": "{target}"})
    assert option.validate_config({"target": "--evil", "authorized": True})


def test_tool_center_options_presets_custom_and_findings(qtbot, tmp_path):
    from sentinel.gui.tool_center_panel import ToolCenterPanel
    from sentinel.modules.adapters.registry import get_cached_registry

    db = tmp_path / "s.db"
    init_database(db)
    config = ConfigService(tmp_path / "settings.json")
    panel = ToolCenterPanel(config=config, db_path=db)
    qtbot.addWidget(panel)
    try:
        panel.select_tool("nmap")
        panel._set_widget(panel._field_widgets["target"], "192.0.2.1")
        panel.save_preset("lab")
        panel.extra_edit.setText("--reason")
        panel.timeout_spin.setValue(120)
        panel.save_options()
        assert "--reason" in panel.cmd_preview.text()
        panel.select_tool("yara")
        panel.select_tool("nmap")
        assert panel._form_values()["target"] == "192.0.2.1" and panel.timeout_spin.value() == 120

        script = tmp_path / "t.py"
        script.write_text("print('ALERT one')\nprint('fine')\n", encoding="utf-8")
        panel.save_custom_tool({
            "name": "Mine", "executable": sys.executable, "arguments": f'"{script}"', "pattern": "ALERT", "severity": "high",
        })
        assert panel._adapter.display_name == "Mine"
        panel.auth_cb.setChecked(True)
        panel.start_run(panel._build_config())
        qtbot.waitUntil(lambda: not panel.current_task, timeout=15000)
        assert panel.findings_table.rowCount() == 1 and "fine" in panel.raw_out.toPlainText()
        assert panel.save_findings() == 1 and panel.save_findings() == 1
        with get_connection(db) as conn:
            assert conn.execute("SELECT COUNT(*) FROM findings").fetchone()[0] == 1
        panel.export_result(tmp_path / "out.json")
        assert json.loads((tmp_path / "out.json").read_text(encoding="utf-8"))["findings"]
        saved = ConfigService(tmp_path / "settings.json")
        saved.load()
        assert saved.settings.custom_tools[0]["name"] == "Mine"
        assert saved.settings.tool_presets["nmap"]["lab"]["target"] == "192.0.2.1"
    finally:
        get_cached_registry().remove("custom:Mine")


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
