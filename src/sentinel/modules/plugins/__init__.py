"""Plugin and extension system for SENTINEL.

Modules should be independently discoverable and testable.  Plugin manifests
define identifier, version, supported platforms, dependencies, permissions,
input/output types, entry point, and compatibility version.

Per project specification section 16:
- Do not load arbitrary plugins with elevated privileges
- Clearly identify third-party code, validate manifests
- Require user approval before enabling plugins with system access or network
  capabilities
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Optional

from sentinel.core.logging import get_logger

log = get_logger(__name__)


@dataclass
class PluginManifest:
    """Plugin manifest defining metadata and requirements."""

    plugin_id: str
    version: str
    display_name: str
    description: str
    supported_platforms: list[str]  # e.g. ["linux", "windows"]
    required_dependencies: list[str] = field(default_factory=list)
    optional_dependencies: list[str] = field(default_factory=list)
    required_permissions: list[str] = field(default_factory=list)
    input_types: list[str] = field(default_factory=list)
    output_types: list[str] = field(default_factory=list)
    entry_point: str = ""
    compatibility_version: str = "1.0"
    is_third_party: bool = False


@dataclass
class PluginInfo:
    """Runtime information about a loaded plugin."""

    manifest: PluginManifest
    enabled: bool = False
    loaded: bool = False
    error: Optional[str] = None


class PluginRegistry:
    """Registry for plugin manifests and runtime state.

    Does not load or execute plugins — only tracks metadata.  Plugins with
    system access or network capabilities require explicit user approval.
    """

    def __init__(self):
        self._plugins: dict[str, PluginInfo] = {}

    def register(self, manifest: PluginManifest) -> None:
        """Register a plugin manifest."""
        info = PluginInfo(manifest=manifest)
        self._plugins[manifest.plugin_id] = info
        log.debug("Registered plugin %r v%s", manifest.plugin_id, manifest.version)

    def get_plugin(self, plugin_id: str) -> Optional[PluginInfo]:
        return self._plugins.get(plugin_id)

    def list_plugins(self) -> list[PluginInfo]:
        return list(self._plugins.values())

    def enabled_plugins(self) -> list[PluginInfo]:
        return [p for p in self._plugins.values() if p.enabled]

    def requires_user_approval(self, manifest: PluginManifest) -> bool:
        """Return True if the plugin requires explicit user approval before
        being enabled (system access or network capabilities)."""
        sensitive = {"system_access", "network", "admin", "root"}
        return bool(set(manifest.required_permissions) & sensitive)

    def enable_plugin(self, plugin_id: str, user_approved: bool = False) -> bool:
        """Enable a plugin.

        If the plugin requires user approval (system/network access) and
        ``user_approved`` is False, the plugin is not enabled.
        """
        info = self._plugins.get(plugin_id)
        if info is None:
            return False

        if self.requires_user_approval(info.manifest) and not user_approved:
            log.warning(
                "Plugin %r requires user approval for permissions: %s",
                plugin_id, info.manifest.required_permissions,
            )
            info.error = "User approval required"
            return False

        info.enabled = True
        info.loaded = True
        log.info("Plugin %r enabled", plugin_id)
        return True

    def disable_plugin(self, plugin_id: str) -> bool:
        info = self._plugins.get(plugin_id)
        if info is None:
            return False
        info.enabled = False
        info.loaded = False
        return True


def build_default_registry() -> PluginRegistry:
    """Return an empty plugin registry (no built-in plugins).

    Plugins are discovered and registered at runtime from user installations.
    """
    return PluginRegistry()


from sentinel.modules.plugins.discovery import (  # noqa: E402
    DiscoveryResult,
    discover_plugins,
    parse_manifest,
    user_plugins_dir,
)

__all__ = [
    "PluginManifest",
    "PluginInfo",
    "PluginRegistry",
    "build_default_registry",
    "DiscoveryResult",
    "discover_plugins",
    "parse_manifest",
    "user_plugins_dir",
]

