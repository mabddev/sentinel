"""Tests for live AI provider HTTP calls and redaction."""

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
# AI panel configuration
# ------------------------------------------------------------------ #
def test_ai_panel_applies_in_memory_config(qapp):
    from sentinel.gui.ai_panel import AIAssistantPanel

    panel = AIAssistantPanel()
    try:
        panel.base_url_edit.setText("http://localhost:11434")
        panel.model_combo.setEditText("llama3.2")
        panel._apply_config()
        provider = panel._current_provider()
        assert provider.config.base_url == "http://localhost:11434"
        assert provider.config.model == "llama3.2"
    finally:
        panel.close()
        panel.deleteLater()
        qapp.processEvents()
