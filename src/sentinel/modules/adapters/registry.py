"""Adapter registry for SENTINEL tool adapters.

Discovers and manages registered adapters.  Missing optional tools produce
a helpful explanation rather than a crash.
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from typing import Iterable, Optional

from sentinel.core.logging import get_logger
from sentinel.modules.adapters.base import BaseAdapter
from sentinel.modules.adapters.executables import set_custom_paths

log = get_logger(__name__)


class AdapterRegistry:
    """Registry of tool adapters."""

    def __init__(self):
        self._adapters: dict[str, BaseAdapter] = {}

    def register(self, adapter: BaseAdapter) -> None:
        """Register an adapter instance."""
        self._adapters[adapter.adapter_id] = adapter
        log.debug("Registered adapter %r (available=%s)", adapter.executable_name, adapter.is_available())

    def remove(self, name: str) -> None:
        self._adapters.pop(name, None)

    def get_adapter(self, name: str) -> Optional[BaseAdapter]:
        return self._adapters.get(name)

    def list_adapters(self) -> list[BaseAdapter]:
        return list(self._adapters.values())

    def available_adapters(self) -> list[BaseAdapter]:
        return [a for a in self._adapters.values() if a.is_available()]

    def unavailable_adapters(self) -> list[BaseAdapter]:
        return [a for a in self._adapters.values() if not a.is_available()]


def build_default_registry(custom_tools: Iterable[dict] = ()) -> AdapterRegistry:
    """Return an adapter registry with all built-in adapters registered.

    Adapters for missing tools are still registered but report as
    unavailable with a helpful error message.  All adapters are read-only
    or require explicit authorization before active use.

    ``custom_tools`` are tool definitions saved by the user; invalid ones are
    skipped.
    """
    registry = AdapterRegistry()

    # Import here so missing optional dependencies don't break registration.
    from sentinel.modules.adapters.binwalk_adapter import BinwalkAdapter
    from sentinel.modules.adapters.capinfos_adapter import CapinfosAdapter
    from sentinel.modules.adapters.clamscan_adapter import ClamscanAdapter
    from sentinel.modules.adapters.custom_adapter import CustomAdapter, validate_definition
    from sentinel.modules.adapters.exiftool_adapter import ExifToolAdapter
    from sentinel.modules.adapters.file_adapter import FileTypeAdapter
    from sentinel.modules.adapters.gitleaks_adapter import GitleaksAdapter
    from sentinel.modules.adapters.gpg_adapter import GpgVerifyAdapter
    from sentinel.modules.adapters.hashcat_adapter import HashcatAdapter
    from sentinel.modules.adapters.hashsum_adapter import HashsumAdapter
    from sentinel.modules.adapters.john_adapter import JohnAdapter
    from sentinel.modules.adapters.journalctl_adapter import JournalctlAdapter
    from sentinel.modules.adapters.mmls_adapter import MmlsAdapter
    from sentinel.modules.adapters.nmap_adapter import NmapAdapter
    from sentinel.modules.adapters.openssl_adapter import OpenSSLAdapter
    from sentinel.modules.adapters.readelf_adapter import ReadelfAdapter
    from sentinel.modules.adapters.ssdeep_adapter import SsdeepAdapter
    from sentinel.modules.adapters.sshkeygen_adapter import SshKeygenAdapter
    from sentinel.modules.adapters.strings_adapter import StringsAdapter
    from sentinel.modules.adapters.suricata_adapter import SuricataAdapter
    from sentinel.modules.adapters.tcpdump_adapter import TcpdumpAdapter
    from sentinel.modules.adapters.tshark_adapter import TSharkAdapter
    from sentinel.modules.adapters.volatility_adapter import VolatilityAdapter
    from sentinel.modules.adapters.wevtutil_adapter import WevtutilAdapter
    from sentinel.modules.adapters.yara_adapter import YaraAdapter
    from sentinel.modules.adapters.zeek_adapter import ZeekAdapter

    adapter_classes = (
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
        CapinfosAdapter,
        GitleaksAdapter,
        GpgVerifyAdapter,
        MmlsAdapter,
        ReadelfAdapter,
        SsdeepAdapter,
        SshKeygenAdapter,
        SuricataAdapter,
        VolatilityAdapter,
        WevtutilAdapter,
    )
    # Each adapter runs its tool once to read the version; do that in parallel.
    with ThreadPoolExecutor(max_workers=8) as pool:
        for adapter in pool.map(lambda cls: cls(), adapter_classes):
            registry.register(adapter)

    for definition in custom_tools:
        problems = validate_definition(definition)
        if problems:
            log.warning("Skipping custom tool %r: %s", definition.get("name"), " ".join(problems))
        else:
            registry.register(CustomAdapter(definition))

    return registry


_SHARED_REGISTRY: AdapterRegistry | None = None


def get_cached_registry() -> AdapterRegistry:
    """Return a lazily built process-wide registry to avoid repeated
    version-detection subprocesses during GUI startup."""
    global _SHARED_REGISTRY
    if _SHARED_REGISTRY is None:
        _SHARED_REGISTRY = build_default_registry()
    return _SHARED_REGISTRY


def configure_custom_paths(tool_options: dict[str, dict]) -> None:
    """Apply the program files the user chose in the Tool Center."""
    set_custom_paths(
        {name: str(o["path"]) for name, o in tool_options.items() if isinstance(o, dict) and o.get("path")}
    )


def scan_tools(custom_tools: Iterable[dict] = ()) -> AdapterRegistry:
    """Detect every tool again.  Safe to call from a background job."""
    return build_default_registry(custom_tools)


def set_cached_registry(registry: AdapterRegistry) -> None:
    """Share a newly scanned registry with every panel."""
    global _SHARED_REGISTRY
    _SHARED_REGISTRY = registry
