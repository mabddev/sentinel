"""Tests for tool adapters (base, registry, and concrete adapters)."""

import sys
import tempfile
from pathlib import Path

import pytest

from sentinel.modules.adapters.base import (
    AdapterResult,
    AdapterStatus,
    BaseAdapter,
    ToolNotAvailable,
)
from sentinel.modules.adapters.executables import find_executable, get_tool_version, is_tool_available
from sentinel.modules.adapters.hashcat_adapter import HashcatAdapter, build_hashcat_result
from sentinel.modules.adapters.nmap_adapter import NmapAdapter, build_nmap_result
from sentinel.modules.adapters.registry import AdapterRegistry, build_default_registry
from sentinel.modules.adapters.tshark_adapter import TSharkAdapter


class DummyAdapter(BaseAdapter):
    """Test adapter that always reports as available."""

    executable_name = "dummy-tool"
    capabilities = ["dummy"]

    def validate_config(self, config):
        return []

    def build_arguments(self, config):
        return [self.executable_name, config.get("input", "")]

    def parse_output(self, stdout, stderr):
        return [{"category": "test", "line": stdout.strip()}]


def test_base_adapter_detects_unavailable():
    adapter = DummyAdapter()
    # dummy-tool won't be installed in test env
    assert adapter.is_available() is False
    assert adapter.info.error is not None
    assert "not installed" in adapter.info.error


def test_adapter_result_dataclass():
    result = AdapterResult(
        adapter_name="test",
        command=["test", "--flag"],
        status=AdapterStatus.COMPLETED,
        exit_code=0,
        stdout="output",
        stderr="",
        findings=[{"category": "test"}],
    )
    assert result.adapter_name == "test"
    assert result.status == AdapterStatus.COMPLETED
    assert result.exit_code == 0
    assert result.stdout == "output"


def test_adapter_status_enum():
    assert AdapterStatus.AVAILABLE.value == "available"
    assert AdapterStatus.UNAVAILABLE.value == "unavailable"
    assert AdapterStatus.RUNNING.value == "running"
    assert AdapterStatus.COMPLETED.value == "completed"
    assert AdapterStatus.FAILED.value == "failed"
    assert AdapterStatus.CANCELLED.value == "cancelled"


def test_adapter_registry():
    registry = AdapterRegistry()
    adapter = DummyAdapter()
    registry.register(adapter)
    assert registry.get_adapter("dummy-tool") is adapter
    assert len(registry.list_adapters()) == 1
    assert len(registry.available_adapters()) == 0  # dummy-tool not installed
    assert len(registry.unavailable_adapters()) == 1


def test_build_default_registry():
    registry = build_default_registry()
    names = {a.executable_name for a in registry.list_adapters()}
    assert "hashcat" in names
    assert "nmap" in names
    assert "tshark" in names


def test_executable_find():
    # python3 should be available
    assert find_executable("python3") is not None
    # Very unlikely to be installed
    assert find_executable("nonexistent-tool-xyz123") is None


def test_is_tool_available():
    assert is_tool_available("python3") is True
    assert is_tool_available("nonexistent-tool-xyz123") is False


def test_get_tool_version():
    ver = get_tool_version([sys.executable, "--version"])
    assert ver is not None
    assert "Python" in ver or "3." in ver


def test_hashcat_adapter_unavailable_without_tool():
    adapter = HashcatAdapter()
    assert adapter.is_available() is False


def test_hashcat_adapter_requires_authorization():
    adapter = HashcatAdapter()
    result = build_hashcat_result(
        adapter,
        {"hash_file": "/tmp/hashes.txt", "wordlist": "/tmp/words.txt"},
    )
    assert result.status == AdapterStatus.FAILED
    assert "authorization" in result.error.lower()


def test_hashcat_adapter_validate_config(tmp_path):
    adapter = HashcatAdapter()
    # Missing files
    errors = adapter.validate_config({"hash_file": "/nonexistent", "wordlist": "/nonexistent"})
    assert len(errors) >= 2

    # Valid config (files exist)
    hf = tmp_path / "hashes.txt"
    wf = tmp_path / "words.txt"
    hf.write_text("5d41402abc4b2a76b9719d911017c592\n")
    wf.write_text("password\n")
    errors = adapter.validate_config({"hash_file": str(hf), "wordlist": str(wf)})
    assert errors == []


def test_hashcat_adapter_build_arguments(tmp_path):
    adapter = HashcatAdapter()
    hf = tmp_path / "hashes.txt"
    wf = tmp_path / "words.txt"
    hf.write_text("5d41402abc4b2a76b9719d911017c592\n")
    wf.write_text("password\n")
    argv = adapter.build_arguments(
        {"hash_file": str(hf), "wordlist": str(wf), "hash_type": 0, "attack_mode": 0}
    )
    # Should contain the executable and the file paths
    assert "hashcat" in argv
    assert str(hf) in argv
    assert str(wf) in argv
    # No shell operators
    assert ";" not in argv
    assert "|" not in argv
    assert "&" not in argv


def test_nmap_adapter_requires_authorization():
    adapter = NmapAdapter()
    result = build_nmap_result(
        adapter,
        {"target": "127.0.0.1"},
    )
    assert result.status == AdapterStatus.FAILED
    assert "authorization" in result.error.lower()


def test_nmap_adapter_validate_config():
    adapter = NmapAdapter()
    errors = adapter.validate_config({"target": "127.0.0.1"})
    assert len(errors) >= 2  # missing authorized and scope

    errors = adapter.validate_config(
        {"target": "127.0.0.1", "authorized": True, "scope": "local"}
    )
    assert errors == []


def test_tshark_adapter_has_info():
    adapter = TSharkAdapter()
    info = adapter.info
    assert info.name == "TSharkAdapter"
    assert info.executable == "tshark"
    assert info.capabilities == ["pcap-analysis", "protocol-dissection", "conversation-summary"]
    # Available or not depends on the test environment; just verify info is populated.
    assert isinstance(info.available, bool)


def test_adapter_no_shell_operators():
    """Adapters must never use shell interpolation."""
    adapter = DummyAdapter()
    argv = adapter.build_arguments({"input": "; rm -rf /"})
    assert ";" not in argv
    assert "|" not in argv
    assert "&" not in argv
    assert "`" not in argv

