"""Tests for the configuration service."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from sentinel.core.config import AppSettings, ConfigService


def test_default_settings():
    s = AppSettings()
    assert s.low_resource_mode is False
    assert s.log_level == "INFO"
    assert s.max_concurrent_jobs == 4
    assert s.theme == "system"
    assert s.recent_files == []


def test_save_and_load_roundtrip(tmp_path):
    settings_path = tmp_path / "settings.json"
    config = ConfigService(path=settings_path)
    config.set("low_resource_mode", True)
    config.set("max_concurrent_jobs", 8)
    config.set("theme", "dark")
    config.save()

    assert settings_path.exists()
    data = json.loads(settings_path.read_text(encoding="utf-8"))
    assert data["low_resource_mode"] is True
    assert data["max_concurrent_jobs"] == 8
    assert data["theme"] == "dark"

    # Load into a fresh service.
    config2 = ConfigService(path=settings_path)
    config2.load()
    assert config2.settings.low_resource_mode is True
    assert config2.settings.max_concurrent_jobs == 8
    assert config2.settings.theme == "dark"


def test_missing_settings_file_uses_defaults(tmp_path):
    settings_path = tmp_path / "nonexistent.json"
    config = ConfigService(path=settings_path)
    config.load()
    assert config.settings.low_resource_mode is False
    assert config.settings.max_concurrent_jobs == 4


def test_get_and_set(tmp_path):
    config = ConfigService(path=tmp_path / "settings.json")
    config.load()
    assert config.get("log_level") == "INFO"
    config.set("log_level", "DEBUG")
    assert config.get("log_level") == "DEBUG"


def test_set_unknown_key_raises(tmp_path):
    config = ConfigService(path=tmp_path / "settings.json")
    config.load()
    with pytest.raises(KeyError):
        config.set("nonexistent_key", "value")

