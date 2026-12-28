"""Adapter registry for SENTINEL tool adapters.

Discovers and manages registered adapters.  Missing optional tools produce
a helpful explanation rather than a crash.
"""

from __future__ import annotations

from typing import Optional

from sentinel.core.logging import get_logger
from sentinel.modules.adapters.base import BaseAdapter

log = get_logger(__name__)


class AdapterRegistry:
    """Registry of tool adapters."""

    def __init__(self):
        self._adapters: dict[str, BaseAdapter] = {}

    def register(self, adapter: BaseAdapter) -> None:
        """Register an adapter instance."""
        self._adapters[adapter.executable_name] = adapter
        log.debug("Registered adapter %r (available=%s)", adapter.executable_name, adapter.is_available())

    def get_adapter(self, name: str) -> Optional[BaseAdapter]:
        return self._adapters.get(name)

    def list_adapters(self) -> list[BaseAdapter]:
        return list(self._adapters.values())

    def available_adapters(self) -> list[BaseAdapter]:
        return [a for a in self._adapters.values() if a.is_available()]

    def unavailable_adapters(self) -> list[BaseAdapter]:
        return [a for a in self._adapters.values() if not a.is_available()]


def build_default_registry() -> AdapterRegistry:
    """Return an adapter registry with all built-in adapters registered.

    Adapters for missing tools are still registered but report as
    unavailable with a helpful error message.
    """
    registry = AdapterRegistry()

    # Import here so missing optional dependencies don't break registration.
    from sentinel.modules.adapters.hashcat_adapter import HashcatAdapter
    from sentinel.modules.adapters.nmap_adapter import NmapAdapter
    from sentinel.modules.adapters.tshark_adapter import TSharkAdapter

    registry.register(HashcatAdapter())
    registry.register(NmapAdapter())
    registry.register(TSharkAdapter())

    return registry

