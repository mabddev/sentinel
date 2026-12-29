"""Application settings / configuration service for SENTINEL.

Stores user settings in a JSON file inside the application data directory
(outside the source tree).  No API keys or secrets are stored here.
"""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field, fields
from pathlib import Path
from typing import Any, Optional

from sentinel.core.logging import get_logger

log = get_logger(__name__)

DEFAULT_SETTINGS = {
    "low_resource_mode": False,
    "log_level": "INFO",
    "max_concurrent_jobs": 4,
    "theme": "system",  # system | light | dark
    "recent_files": [],
    "database_path": "",  # empty means default
}


@dataclass
class AppSettings:
    low_resource_mode: bool = False
    log_level: str = "INFO"
    max_concurrent_jobs: int = 4
    theme: str = "system"
    recent_files: list[str] = field(default_factory=list)
    database_path: str = ""
    auto_detect: bool = True  # scan evidence as soon as it is imported
    auto_update_lists: bool = True  # download Tor and threat lists by itself
    sigma_downloaded: bool = False  # the core Sigma rules are fetched once
    detection_sensitivity: str = "normal"  # low | normal | high
    tool_options: dict[str, dict] = field(default_factory=dict)  # per tool: path, timeout, extra_args, favorite
    tool_presets: dict[str, dict] = field(default_factory=dict)  # per tool: preset name -> form values
    custom_tools: list[dict] = field(default_factory=list)
    ai_provider: str = ""
    ai_options: dict[str, dict] = field(default_factory=dict)  # per provider: base_url, model, api_key_env


def _default_settings_path() -> Path:
    try:  # pragma: no cover - depends on Qt availability
        from PySide6.QtCore import QStandardPaths

        base = QStandardPaths.writableLocation(QStandardPaths.AppLocalDataLocation)
        if base:
            return Path(base) / "settings.json"
    except Exception:
        pass
    return Path.home() / ".sentinel" / "settings.json"


class ConfigService:
    """Loads, saves, and provides access to application settings."""

    def __init__(self, path: Optional[Path] = None):
        self._path = path or _default_settings_path()
        self._settings = AppSettings()
        self._loaded = False

    def load(self) -> AppSettings:
        """Load settings from disk, falling back to defaults on error."""
        if not self._path.exists():
            self._settings = AppSettings()
            self._loaded = True
            return self._settings
        try:
            with self._path.open("r", encoding="utf-8") as f:
                data = json.load(f)
            # Ignore unknown keys and values of the wrong type, so one bad entry
            # in the file cannot stop the app from starting.
            defaults = AppSettings()
            self._settings = AppSettings(**{
                f.name: data[f.name]
                for f in fields(AppSettings)
                if f.name in data and type(data[f.name]) is type(getattr(defaults, f.name))
            })
            log.info("Settings loaded from %s", self._path)
        except (ValueError, OSError, TypeError) as exc:
            log.warning("Failed to load settings (%s); using defaults", exc)
            self._settings = AppSettings()
        self._loaded = True
        return self._settings

    def save(self) -> None:
        """Persist current settings to disk."""
        self._path.parent.mkdir(parents=True, exist_ok=True)
        try:
            with self._path.open("w", encoding="utf-8") as f:
                json.dump(asdict(self._settings), f, indent=2)
            log.debug("Settings saved to %s", self._path)
        except OSError as exc:
            log.exception("Failed to save settings: %s", exc)
            raise

    @property
    def settings(self) -> AppSettings:
        return self._settings

    @settings.setter
    def settings(self, value: AppSettings) -> None:
        self._settings = value

    def get(self, key: str, default: Any = None) -> Any:
        return getattr(self._settings, key, default)

    def set(self, key: str, value: Any) -> None:
        if not hasattr(self._settings, key):
            raise KeyError(f"Unknown setting: {key}")
        setattr(self._settings, key, value)
