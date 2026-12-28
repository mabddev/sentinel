"""Tests for AI provider interface and plugin system."""

import os
from unittest.mock import patch

import pytest

from sentinel.modules.ai.openai_provider import OpenAICompatibleProvider
from sentinel.modules.ai.ollama_provider import OllamaProvider
from sentinel.modules.ai.providers import AIProviderConfig, AIResponse
from sentinel.modules.ai.registry import AIProviderRegistry, build_default_registry
from sentinel.modules.plugins import PluginManifest, PluginRegistry


# ------------------------------------------------------------------ #
# AIProviderConfig / AIResponse
# ------------------------------------------------------------------ #
def test_ai_provider_config():
    cfg = AIProviderConfig(
        provider_id="openai-compatible",
        name="OpenAI",
        base_url="https://api.openai.com/v1",
        api_key_env="SENTINEL_OPENAI_KEY",
        model="gpt-3.5-turbo",
        enabled=False,
        consent_required=True,
        local_only=False,
    )
    assert cfg.provider_id == "openai-compatible"
    assert cfg.consent_required is True
    assert cfg.local_only is False


def test_ai_response():
    resp = AIResponse(
        text="AI response",
        provider="ollama",
        model="llama2",
        evidence_references=["evidence:1"],
        is_hypothesis=True,
        consent_obtained=True,
        redacted=True,
    )
    assert resp.text == "AI response"
    assert resp.is_hypothesis is True
    assert resp.consent_obtained is True
    assert resp.redacted is True


# ------------------------------------------------------------------ #
# OpenAICompatibleProvider
# ------------------------------------------------------------------ #
def test_openai_provider_unavailable_without_key():
    cfg = AIProviderConfig(
        provider_id="openai-compatible",
        name="OpenAI",
        base_url="https://api.openai.com/v1",
        api_key_env="SENTINEL_NONEXISTENT_KEY_XYZ",
    )
    provider = OpenAICompatibleProvider(cfg)
    assert provider.is_available() is False


def test_openai_provider_requires_consent():
    cfg = AIProviderConfig(
        provider_id="openai-compatible",
        name="OpenAI",
        base_url="https://api.openai.com/v1",
        api_key_env="SENTINEL_OPENAI_KEY",
        model="gpt-3.5-turbo",
    )
    provider = OpenAICompatibleProvider(cfg)
    # No API key -> not available
    assert provider.is_available() is False
    # Even if forced, consent is required
    resp = provider.generate("test prompt", consent=False)
    assert resp.consent_obtained is False
    assert resp.text == ""


def test_openai_provider_with_consent():
    cfg = AIProviderConfig(
        provider_id="openai-compatible",
        name="OpenAI",
        base_url="https://api.openai.com/v1",
        api_key_env="SENTINEL_OPENAI_KEY",
        model="gpt-3.5-turbo",
    )
    provider = OpenAICompatibleProvider(cfg)
    resp = provider.generate("explain this finding", consent=True, evidence_references=["ev:1"])
    assert resp.consent_obtained is True
    assert "not verified security evidence" in resp.text
    assert resp.is_hypothesis is True
    assert "ev:1" in resp.evidence_references


# ------------------------------------------------------------------ #
# OllamaProvider
# ------------------------------------------------------------------ #
def test_ollama_provider_unavailable_without_server():
    provider = OllamaProvider()
    assert provider.is_available() is False  # no Ollama running in tests


def test_ollama_provider_is_local():
    provider = OllamaProvider()
    assert provider.is_local_only() is True


# ------------------------------------------------------------------ #
# AIProviderRegistry
# ------------------------------------------------------------------ #
def test_ai_registry():
    registry = AIProviderRegistry()
    provider = OpenAICompatibleProvider()
    registry.register(provider)
    assert registry.get_provider("openai-compatible") is provider
    assert len(registry.list_providers()) == 1
    assert len(registry.available_providers()) == 0  # no API key


def test_build_default_registry():
    registry = build_default_registry()
    ids = {p.provider_id for p in registry.list_providers()}
    assert "openai-compatible" in ids
    assert "ollama" in ids


# ------------------------------------------------------------------ #
# PluginManifest / PluginInfo
# ------------------------------------------------------------------ #
def test_plugin_manifest():
    manifest = PluginManifest(
        plugin_id="my-plugin",
        version="1.0",
        display_name="My Plugin",
        description="A test plugin",
        supported_platforms=["linux", "windows"],
        required_permissions=["network"],
        entry_point="my_plugin:main",
    )
    assert manifest.plugin_id == "my-plugin"
    assert "network" in manifest.required_permissions


# ------------------------------------------------------------------ #
# PluginRegistry
# ------------------------------------------------------------------ #
def test_plugin_registry_register():
    registry = PluginRegistry()
    manifest = PluginManifest(
        plugin_id="test-plugin",
        version="1.0",
        display_name="Test",
        description="Test plugin",
        supported_platforms=["linux"],
    )
    registry.register(manifest)
    info = registry.get_plugin("test-plugin")
    assert info is not None
    assert info.enabled is False


def test_plugin_registry_user_approval_required():
    registry = PluginRegistry()
    manifest = PluginManifest(
        plugin_id="net-plugin",
        version="1.0",
        display_name="Net",
        description="Needs network",
        supported_platforms=["linux"],
        required_permissions=["network"],
    )
    registry.register(manifest)
    assert registry.requires_user_approval(manifest) is True

    # Without user approval, should not enable
    result = registry.enable_plugin("net-plugin", user_approved=False)
    assert result is False
    info = registry.get_plugin("net-plugin")
    assert info.enabled is False

    # With user approval, should enable
    result = registry.enable_plugin("net-plugin", user_approved=True)
    assert result is True
    info = registry.get_plugin("net-plugin")
    assert info.enabled is True


def test_plugin_registry_no_approval_needed():
    registry = PluginRegistry()
    manifest = PluginManifest(
        plugin_id="safe-plugin",
        version="1.0",
        display_name="Safe",
        description="No special perms",
        supported_platforms=["linux"],
    )
    registry.register(manifest)
    assert registry.requires_user_approval(manifest) is False
    result = registry.enable_plugin("safe-plugin", user_approved=False)
    assert result is True


def test_build_default_plugin_registry():
    registry = PluginRegistry()  # empty by default
    assert len(registry.list_plugins()) == 0

