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
    unavailable with a helpful error message.  All adapters are read-only
    or require explicit authorization before active use.
    """
    registry = AdapterRegistry()

    # Import here so missing optional dependencies don't break registration.
    from sentinel.modules.adapters.binwalk_adapter import BinwalkAdapter
    from sentinel.modules.adapters.clamscan_adapter import ClamscanAdapter
    from sentinel.modules.adapters.exiftool_adapter import ExifToolAdapter
    from sentinel.modules.adapters.file_adapter import FileTypeAdapter
    from sentinel.modules.adapters.hashcat_adapter import HashcatAdapter
    from sentinel.modules.adapters.hashsum_adapter import HashsumAdapter
    from sentinel.modules.adapters.john_adapter import JohnAdapter
    from sentinel.modules.adapters.journalctl_adapter import JournalctlAdapter
    from sentinel.modules.adapters.nmap_adapter import NmapAdapter
    from sentinel.modules.adapters.openssl_adapter import OpenSSLAdapter
    from sentinel.modules.adapters.strings_adapter import StringsAdapter
    from sentinel.modules.adapters.tcpdump_adapter import TcpdumpAdapter
    from sentinel.modules.adapters.tshark_adapter import TSharkAdapter
    from sentinel.modules.adapters.yara_adapter import YaraAdapter
    from sentinel.modules.adapters.zeek_adapter import ZeekAdapter

    for adapter_cls in (
        HashcatAdapter,
        NmapAdapter,
        TSharkAdapter,
        JohnAdapter,
        YaraAdapter,
        ZeekAdapter,
        ClamscanAdapter,
        ExifToolAdapter,
        StringsAdapter,
        TcpdumpAdapter,
        JournalctlAdapter,
        BinwalkAdapter,
        OpenSSLAdapter,
        FileTypeAdapter,
        HashsumAdapter,
    ):
        registry.register(adapter_cls())

    return registry


_SHARED_REGISTRY: AdapterRegistry | None = None


def get_cached_registry() -> AdapterRegistry:
    """Return a lazily built process-wide registry to avoid repeated
    version-detection subprocesses during GUI startup."""
    global _SHARED_REGISTRY
    if _SHARED_REGISTRY is None:
        _SHARED_REGISTRY = build_default_registry()
    return _SHARED_REGISTRY
