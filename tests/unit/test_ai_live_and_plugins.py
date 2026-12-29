"""Tests for live AI provider HTTP calls, redaction, and plugin discovery."""

from __future__ import annotations

import io
import json
import sys
from pathlib import Path
from unittest.mock import patch

import pytest

from sentinel.modules.ai.ollama_provider import OllamaProvider
from sentinel.modules.ai.openai_provider import OpenAICompatibleProvider
from sentinel.modules.ai.providers import AIProviderConfig
from sentinel.modules.ai.redaction import redact_sensitive_text
from sentinel.modules.plugins import discover_plugins, parse_manifest, user_plugins_dir


def _fake_response(payload: dict):
    class _Resp:
        status = 200

        def read(self, *_args):
            return json.dumps(payload).encode("utf-8")

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return False

    return _Resp()


# ------------------------------------------------------------------ #
# Redaction
# ------------------------------------------------------------------ #
def test_redaction_removes_sensitive_data_without_leaking_originals():
    text = (
        "Login from 192.0.2.10 user=alice (/home/alice), email alice@example.com, "
        "api_key=sk-abcdefghijklmnopqrstuvwxyz, hash=5d41402abc4b2a76b9719d911017c592"
    )
    result = redact_sensitive_text(text)
    assert result.applied is True
    assert "192.0.2.10" not in result.text
    assert "alice@example.com" not in result.text
    assert "sk-abcdefghijklmnopqrstuvwxyz" not in result.text
    assert "5d41402abc4b2a76b9719d911017c592" not in result.text
    assert "alice" not in result.text
    assert all(
        token not in " ".join(result.summary)
        for token in ("192.0.2.10", "alice", "sk-abcdef", "5d41402")
    )
    assert any("IPv4" in s for s in result.summary)


def test_redaction_can_be_disabled():
    text = "IP 192.0.2.10"
    result = redact_sensitive_text(text, redact=False)
    assert result.text == text and result.applied is False and result.summary == []


# ------------------------------------------------------------------ #
# Live OpenAI-compatible call (mocked transport)
# ------------------------------------------------------------------ #
def test_openai_live_call_with_consent_and_redaction(monkeypatch):
    monkeypatch.setenv("SENTINEL_TEST_OPENAI_KEY", "secret-test-key")
    cfg = AIProviderConfig(
        provider_id="openai-compatible",
        name="OpenAI",
        base_url="https://example.test/v1",
        api_key_env="SENTINEL_TEST_OPENAI_KEY",
        model="test-model",
    )
    provider = OpenAICompatibleProvider(cfg)
    assert provider.is_available() is True

    captured: dict = {}

    def fake_urlopen(req, timeout=None):
        captured["url"] = req.full_url
        captured["headers"] = dict(req.header_items())
        captured["payload"] = json.loads(req.data.decode("utf-8"))
        captured["timeout"] = timeout
        return _fake_response({"model": "test-model", "choices": [{"message": {"content": "Possible brute force."}}]})

    with patch("sentinel.modules.ai.http_client.urllib.request.urlopen", side_effect=fake_urlopen):
        resp = provider.generate(
            "Check 192.0.2.10 password=TopSecret123",
            evidence_references=["finding:1"],
            consent=True,
            redact=True,
        )

    assert resp.consent_obtained is True
    assert resp.is_hypothesis is True
    assert "not verified security evidence" in resp.text
    assert "Possible brute force." in resp.text
    assert captured["url"] == "https://example.test/v1/chat/completions"
    assert captured["headers"].get("Authorization") == "Bearer secret-test-key"
    assert "192.0.2.10" not in captured["payload"]["messages"][1]["content"]
    assert "TopSecret123" not in captured["payload"]["messages"][1]["content"]
    assert "finding:1" in captured["payload"]["messages"][1]["content"]
    assert resp.redaction_summary


def test_openai_no_request_without_consent(monkeypatch):
    monkeypatch.setenv("SENTINEL_TEST_OPENAI_KEY", "secret-test-key")
    provider = OpenAICompatibleProvider(
        AIProviderConfig(
            provider_id="openai-compatible",
            name="OpenAI",
            base_url="https://example.test/v1",
            api_key_env="SENTINEL_TEST_OPENAI_KEY",
        )
    )
    with patch("sentinel.modules.ai.http_client.urllib.request.urlopen") as mocked:
        resp = provider.generate("secret prompt", consent=False)
    assert resp.consent_obtained is False and resp.text == ""
    mocked.assert_not_called()


def test_openai_handles_transport_error(monkeypatch):
    import urllib.error

    monkeypatch.setenv("SENTINEL_TEST_OPENAI_KEY", "secret-test-key")
    provider = OpenAICompatibleProvider(
        AIProviderConfig(
            provider_id="openai-compatible",
            name="OpenAI",
            base_url="https://example.test/v1",
            api_key_env="SENTINEL_TEST_OPENAI_KEY",
            model="test-model",
        )
    )
    with patch(
        "sentinel.modules.ai.http_client.urllib.request.urlopen",
        side_effect=urllib.error.URLError("offline"),
    ):
        resp = provider.generate("hello", consent=True)
    assert resp.error and "Could not reach" in resp.error
    assert resp.text == ""


# ------------------------------------------------------------------ #
# Live Ollama call (mocked transport)
# ------------------------------------------------------------------ #
def test_ollama_live_call_local_only():
    captured: dict = {}

    def fake_urlopen(req, timeout=None):
        captured["url"] = req.full_url
        captured["payload"] = json.loads(req.data.decode("utf-8"))
        return _fake_response({"model": "llama3.2", "message": {"content": "Review manually."}})

    provider = OllamaProvider(
        AIProviderConfig(
            provider_id="ollama",
            name="Ollama",
            base_url="http://localhost:11434",
            model="llama3.2",
            local_only=True,
        )
    )
    assert provider.is_local_only() is True
    with patch("sentinel.modules.ai.http_client.urllib.request.urlopen", side_effect=fake_urlopen):
        resp = provider.generate("Explain 192.0.2.10", consent=True, redact=True)
    assert resp.consent_obtained is True
    assert resp.is_hypothesis is True
    assert captured["url"] == "http://localhost:11434/api/chat"
    assert "192.0.2.10" not in captured["payload"]["messages"][1]["content"]


def test_ollama_blocks_external_endpoint_under_local_only():
    provider = OllamaProvider(
        AIProviderConfig(
            provider_id="ollama",
            name="Ollama",
            base_url="http://remote.example:11434",
            model="llama3.2",
            local_only=True,
        )
    )
    with patch("sentinel.modules.ai.http_client.urllib.request.urlopen") as mocked:
        resp = provider.generate("hello", consent=True)
    assert resp.consent_obtained is False
    assert "Local-only guard" in (resp.error or "")
    mocked.assert_not_called()


# ------------------------------------------------------------------ #
# Plugin discovery
# ------------------------------------------------------------------ #
def _manifest_dict(**overrides):
    base = {
        "plugin_id": "sample.plugin",
        "version": "1.2.0",
        "display_name": "Sample Plugin",
        "description": "Metadata-only sample",
        "supported_platforms": ["*"],
        "required_dependencies": [],
        "optional_dependencies": [],
        "required_permissions": [],
        "input_types": ["events"],
        "output_types": ["findings"],
        "entry_point": "sample_plugin:main",
        "compatibility_version": "1.0",
    }
    base.update(overrides)
    return base


def test_parse_manifest_valid_and_third_party():
    manifest = parse_manifest(_manifest_dict(), host_platform="linux")
    assert manifest.plugin_id == "sample.plugin"
    assert manifest.is_third_party is True


def test_parse_manifest_rejects_incompatible_and_bad_ids():
    with pytest.raises(ValueError, match="compatibility_version"):
        parse_manifest(_manifest_dict(compatibility_version="9.9"), host_platform="linux")
    with pytest.raises(ValueError, match="plugin_id"):
        parse_manifest(_manifest_dict(plugin_id="../evil"), host_platform="linux")
    with pytest.raises(ValueError, match="does not support"):
        parse_manifest(_manifest_dict(supported_platforms=["windows"]), host_platform="linux")


def test_discover_plugins_loads_valid_and_reports_invalid(tmp_path):
    (tmp_path / "good.json").write_text(json.dumps(_manifest_dict()), encoding="utf-8")
    (tmp_path / "bad.json").write_text("{not json", encoding="utf-8")
    (tmp_path / "wrong_platform.json").write_text(
        json.dumps(_manifest_dict(plugin_id="win.only", supported_platforms=["windows"])),
        encoding="utf-8",
    )
    result = discover_plugins(tmp_path, host_platform="linux")
    assert len(result.loaded_files) == 1
    assert len(result.errors) == 2
    assert result.registry.get_plugin("sample.plugin") is not None

    info = result.registry.get_plugin("sample.plugin")
    assert info.enabled is False


def test_discover_plugins_approval_gate(tmp_path):
    (tmp_path / "net.json").write_text(
        json.dumps(_manifest_dict(required_permissions=["network"])), encoding="utf-8"
    )
    registry = discover_plugins(tmp_path, host_platform="linux").registry
    assert registry.enable_plugin("sample.plugin", user_approved=False) is False
    assert registry.enable_plugin("sample.plugin", user_approved=True) is True


def test_user_plugins_dir_is_under_home():
    assert user_plugins_dir().is_absolute()
    assert "SENTINEL" in str(user_plugins_dir())


# ------------------------------------------------------------------ #
# AI panel config & plugin discovery UI
# ------------------------------------------------------------------ #
def test_ai_panel_applies_in_memory_config_and_scans_plugins(qapp, tmp_path):
    from sentinel.gui.ai_panel import AIAssistantPanel
    from sentinel.gui.plugins_dialog import PluginsDialog

    plugins = tmp_path / "plugins"
    plugins.mkdir()
    (plugins / "p.json").write_text(json.dumps(_manifest_dict()), encoding="utf-8")
    dialog = PluginsDialog(plugins)
    panel = AIAssistantPanel()
    try:
        panel.base_url_edit.setText("http://localhost:11434")
        panel.model_combo.setEditText("llama3.2")
        panel._apply_config()
        provider = panel._current_provider()
        assert provider.config.base_url == "http://localhost:11434"
        assert provider.config.model == "llama3.2"

        assert dialog.table.rowCount() == 1
        assert dialog.table.item(0, 0).text() == "sample.plugin"
        assert dialog.table.item(0, 4).text() == "Yes"
    finally:
        panel.close()
        panel.deleteLater()
        qapp.processEvents()
