"""Safe discovery and validation of third-party plugin manifests.

SENTINEL never imports or executes third-party plugin code from discovered
directories.  Discovery reads small JSON manifests, validates their schema
and compatibility, and registers metadata only.  Plugins requesting system
access or network capabilities still require explicit user approval before
being marked enabled.

Per project specification section 16.
"""

from __future__ import annotations

import json
import platform
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path

from sentinel.core.logging import get_logger
from sentinel.modules.plugins import PluginManifest, PluginRegistry

log = get_logger(__name__)

SUPPORTED_COMPATIBILITY = "1.0"
MAX_MANIFEST_BYTES = 64 * 1024
_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$")
_VERSION_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,31}$")
_REQUIRED = (
    "plugin_id",
    "version",
    "display_name",
    "description",
    "supported_platforms",
    "entry_point",
    "compatibility_version",
)


@dataclass
class DiscoveryResult:
    """Outcome of scanning a plugins directory."""

    registry: PluginRegistry = field(default_factory=PluginRegistry)
    loaded_files: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)


def current_platform() -> str:
    """Return the normalized host platform name used in manifests."""
    if sys.platform.startswith("win"):
        return "windows"
    if sys.platform == "darwin":
        return "macos"
    return "linux"


def user_plugins_dir() -> Path:
    """Return the platform-appropriate user plugins directory."""
    if sys.platform.startswith("win"):
        base = Path.home() / "AppData" / "Local" / "SENTINEL"
    elif sys.platform == "darwin":
        base = Path.home() / "Library" / "Application Support" / "SENTINEL"
    else:
        base = Path.home() / ".local" / "share" / "SENTINEL"
    return base / "plugins"


def parse_manifest(data: dict, *, host_platform: str | None = None) -> PluginManifest:
    """Validate a manifest dictionary and return a :class:`PluginManifest`.

    Raises ``ValueError`` on invalid, unsupported, or incompatible manifests.
    """
    if not isinstance(data, dict):
        raise ValueError("manifest must be a JSON object")
    missing = [k for k in _REQUIRED if k not in data]
    if missing:
        raise ValueError(f"missing required fields: {', '.join(missing)}")

    plugin_id = str(data["plugin_id"])
    if not _ID_RE.match(plugin_id):
        raise ValueError("invalid plugin_id (allowed: letters, digits, '.', '_', '-')")
    version = str(data["version"])
    if not _VERSION_RE.match(version):
        raise ValueError("invalid version")
    compat = str(data["compatibility_version"])
    if compat != SUPPORTED_COMPATIBILITY:
        raise ValueError(f"unsupported compatibility_version {compat!r} (supported: {SUPPORTED_COMPATIBILITY})")

    platforms = data["supported_platforms"]
    if not isinstance(platforms, list) or not platforms or not all(isinstance(p, str) for p in platforms):
        raise ValueError("supported_platforms must be a non-empty list of strings")
    host = host_platform or current_platform()
    if host not in platforms and "*" not in platforms:
        raise ValueError(f"plugin does not support this platform ({host})")

    def _str_list(key: str) -> list[str]:
        val = data.get(key, [])
        if not isinstance(val, list) or not all(isinstance(x, str) for x in val):
            raise ValueError(f"{key} must be a list of strings")
        return list(val)

    return PluginManifest(
        plugin_id=plugin_id,
        version=version,
        display_name=str(data["display_name"])[:120],
        description=str(data["description"])[:500],
        supported_platforms=platforms,
        required_dependencies=_str_list("required_dependencies"),
        optional_dependencies=_str_list("optional_dependencies"),
        required_permissions=_str_list("required_permissions"),
        input_types=_str_list("input_types"),
        output_types=_str_list("output_types"),
        entry_point=str(data["entry_point"])[:300],
        compatibility_version=compat,
        is_third_party=True,
    )


def discover_plugins(
    plugins_dir: Path | None = None,
    *,
    host_platform: str | None = None,
) -> DiscoveryResult:
    """Scan ``plugins_dir`` for ``*.json`` manifests without executing code.

    Invalid or incompatible manifests are reported in ``result.errors`` and
    skipped; one bad plugin never prevents startup.
    """
    result = DiscoveryResult()
    directory = plugins_dir or user_plugins_dir()
    if not directory.is_dir():
        return result

    for manifest_path in sorted(directory.glob("*.json")):
        try:
            if manifest_path.stat().st_size > MAX_MANIFEST_BYTES:
                result.errors.append(f"{manifest_path.name}: manifest exceeds size limit")
                continue
            raw = manifest_path.read_text(encoding="utf-8")
            data = json.loads(raw)
            manifest = parse_manifest(data, host_platform=host_platform)
            result.registry.register(manifest)
            result.loaded_files.append(manifest_path.name)
        except (OSError, ValueError, UnicodeDecodeError) as exc:
            result.errors.append(f"{manifest_path.name}: {exc}")
            log.warning("Ignoring invalid plugin manifest %s: %s", manifest_path, exc)
    return result
