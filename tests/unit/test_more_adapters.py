"""Tests for expanded CLI tool adapters and dynamic Tool Center forms."""

from __future__ import annotations

import json
import os
import stat
import sys
from pathlib import Path

import pytest

from sentinel.modules.adapters import executables
from sentinel.modules.adapters.base import AdapterField, AdapterStatus
from sentinel.modules.adapters.binwalk_adapter import BinwalkAdapter
from sentinel.modules.adapters.clamscan_adapter import ClamscanAdapter
from sentinel.modules.adapters.exiftool_adapter import ExifToolAdapter
from sentinel.modules.adapters.file_adapter import FileTypeAdapter
from sentinel.modules.adapters.hashsum_adapter import HashsumAdapter
from sentinel.modules.adapters.helpers import validate_no_option_prefix, validate_safe_option
from sentinel.modules.adapters.john_adapter import JohnAdapter, build_john_result
from sentinel.modules.adapters.journalctl_adapter import JournalctlAdapter
from sentinel.modules.adapters.openssl_adapter import OpenSSLAdapter
from sentinel.modules.adapters.registry import build_default_registry
from sentinel.modules.adapters.strings_adapter import StringsAdapter
from sentinel.modules.adapters.tcpdump_adapter import TcpdumpAdapter
from sentinel.modules.adapters.tshark_adapter import TSharkAdapter
from sentinel.modules.adapters.yara_adapter import YaraAdapter
from sentinel.modules.adapters.zeek_adapter import ZeekAdapter


def _with_fake_tool(monkeypatch, tmp_path: Path, name: str, body: str) -> Path:
    """Install a fake CLI tool, written in Python, that adapters will launch."""
    script = tmp_path / name
    script.write_text(f"#!{sys.executable}\nimport sys\n{body}\n", encoding="utf-8")
    script.chmod(script.stat().st_mode | stat.S_IEXEC)
    monkeypatch.setenv("PATH", os.pathsep.join([str(tmp_path), os.environ.get("PATH", "")]))
    if os.name == "nt":
        # Windows cannot execute shebang scripts, so start the interpreter instead.
        find, resolve = executables.find_executable, executables.resolve_command
        monkeypatch.setattr(executables, "find_executable", lambda n: str(script) if n == name else find(n))
        monkeypatch.setattr(
            executables,
            "resolve_command",
            lambda argv: [sys.executable, str(script), *argv[1:]] if argv[0] == name else resolve(argv),
        )
    return script


# ------------------------------------------------------------------ #
# Registry & declarative form metadata
# ------------------------------------------------------------------ #
def test_default_registry_contains_expanded_toolset():
    names = {a.executable_name for a in build_default_registry().list_adapters()}
    expected = {
        "hashcat", "nmap", "tshark", "john", "yara", "zeek", "clamscan",
        "exiftool", "strings", "tcpdump", "journalctl", "binwalk", "openssl",
        "file", "sha256sum", "capinfos", "gitleaks", "gpg", "mmls", "readelf",
        "ssdeep", "ssh-keygen", "suricata", "vol", "wevtutil",
    }
    assert expected.issubset(names)


def test_every_adapter_declares_fields_and_no_shell_injection():
    for adapter in build_default_registry().list_adapters():
        assert isinstance(adapter.fields, tuple)
        assert all(isinstance(f, AdapterField) for f in adapter.fields)
        assert adapter.description
        # Build arguments for a benign config without shell metacharacters.
        cfg = {f.key: "/tmp/sentinel-test-file" for f in adapter.fields}
        for f in adapter.fields:
            if f.kind == "integer":
                cfg[f.key] = f.minimum or 1
            elif f.kind == "choice":
                cfg[f.key] = f.default or (f.choices[0] if f.choices else "")
        cfg["authorized"] = True
        try:
            argv = adapter.build_arguments(cfg)
        except (KeyError, ValueError):
            continue
        assert isinstance(argv, list) and argv
        assert all(isinstance(a, str) for a in argv)
        assert ";" not in argv


def test_tshark_fields_flag_not_repeated():
    adapter = TSharkAdapter()
    argv = adapter.build_arguments({"capture_file": "/tmp/a.pcap"})
    assert argv.count("-T") == 1
    assert "-e" in argv


# ------------------------------------------------------------------ #
# Helpers
# ------------------------------------------------------------------ #
def test_helper_option_injection_rejected():
    errors: list[str] = []
    validate_no_option_prefix("--evil", "target", errors)
    validate_safe_option("a; rm -rf /", "filter", errors, "")
    assert len(errors) == 2


# ------------------------------------------------------------------ #
# YARA
# ------------------------------------------------------------------ #
def test_yara_arguments_and_parsing(tmp_path):
    rules = tmp_path / "rules.yar"
    rules.write_text('rule Test { condition: true }\n', encoding="utf-8")
    target = tmp_path / "sample.bin"
    target.write_bytes(b"hello")

    adapter = YaraAdapter()
    assert adapter.validate_config({"rules_file": str(rules), "target": str(target)}) == []
    argv = adapter.build_arguments({"rules_file": str(rules), "target": str(target), "recursive": "Yes"})
    assert argv == ["yara", "-r", str(rules), str(target)]

    findings = adapter.parse_output("TestRule /tmp/sample.bin\n", "")
    assert len(findings) == 1
    assert findings[0]["category"] == "yara_match"
    assert findings[0]["observed_data"]["rule"] == "TestRule"


def test_yara_option_injection_rejected(tmp_path):
    rules = tmp_path / "rules.yar"
    rules.write_text("x", encoding="utf-8")
    adapter = YaraAdapter()
    errors = adapter.validate_config({"rules_file": str(rules), "target": "--version"})
    assert any("option injection" in e for e in errors)


def test_yara_run_with_fake_executable(monkeypatch, tmp_path):
    _with_fake_tool(monkeypatch, tmp_path, "yara", 'print("FakeMatch", sys.argv[2])')
    rules = tmp_path / "r.yar"
    rules.write_text("rule FakeMatch { condition: true }", encoding="utf-8")
    result = YaraAdapter().run({"rules_file": str(rules), "target": str(rules)})
    assert result.status == AdapterStatus.COMPLETED
    assert result.findings[0]["observed_data"]["rule"] == "FakeMatch"


# ------------------------------------------------------------------ #
# Zeek
# ------------------------------------------------------------------ #
def test_zeek_parses_notice_and_conn_logs(monkeypatch, tmp_path):
    out_dir = tmp_path / "logs"
    out_dir.mkdir()
    pcap = tmp_path / "cap.pcap"
    pcap.write_bytes(b"\xd4\xc3\xb2\xa1")
    _with_fake_tool(
        monkeypatch,
        tmp_path,
        "zeek",
        'if sys.argv[1] == "-v": print("zeek 6.0"); sys.exit()\n'
        'open("notice.log", "w").write("#fields\\tnote\\tmsg\\tsrc\\tdst\\nScan::Port_Scan\\tport scan\\t192.0.2.1\\t198.51.100.2\\n")\n'
        'open("conn.log", "w").write("#fields\\tid.orig_h\\tid.resp_h\\tid.resp_p\\tproto\\tservice\\n192.0.2.1\\t198.51.100.2\\t443\\ttcp\\tssl\\n")\n',
    )
    adapter = ZeekAdapter()
    assert adapter.validate_config({"capture_file": str(pcap), "output_dir": str(out_dir)}) == []
    argv = adapter.build_arguments({"capture_file": str(pcap), "output_dir": str(out_dir)})
    assert "-r" in argv and str(pcap) in argv

    result = adapter.run({"capture_file": str(pcap), "output_dir": str(out_dir)})
    assert result.status == AdapterStatus.COMPLETED
    categories = {f["category"] for f in result.findings}
    assert categories == {"zeek_notice", "zeek_connection"}


# ------------------------------------------------------------------ #
# John the Ripper
# ------------------------------------------------------------------ #
def test_john_requires_authorization(tmp_path):
    hashes = tmp_path / "hashes.txt"
    hashes.write_text("user:5d41402abc4b2a76b9719d911017c592\n", encoding="utf-8")
    words = tmp_path / "words.txt"
    words.write_text("password\n", encoding="utf-8")
    adapter = JohnAdapter()
    cfg = {"hash_file": str(hashes), "wordlist": str(words)}
    assert "authorization" in " ".join(adapter.validate_config(cfg)).lower()
    result = build_john_result(adapter, cfg)
    assert result.status == AdapterStatus.FAILED
    assert "authorization" in result.error.lower()
    assert adapter.validate_config({**cfg, "authorized": True}) == []


def test_john_redacts_recovered_secrets(monkeypatch, tmp_path):
    hashes = tmp_path / "hashes.txt"
    hashes.write_text("user:5d41402abc4b2a76b9719d911017c592\n", encoding="utf-8")
    words = tmp_path / "words.txt"
    words.write_text("password\n", encoding="utf-8")
    _with_fake_tool(
        monkeypatch,
        tmp_path,
        "john",
        'print("Loaded 1 password hash with 1 salt")\n'
        'print("user:supersecret")\n'
        'print("1g 0:00:00:00 DONE")\n'
        'print("1 password hash cracked, 0 left")\n',
    )
    result = JohnAdapter().run(
        {"hash_file": str(hashes), "wordlist": str(words), "authorized": True}
    )
    assert result.status == AdapterStatus.COMPLETED
    assert all(f.get("redacted") is True for f in result.findings)
    assert "supersecret" not in json.dumps(result.findings)
    assert any(f["observed_data"].get("cracked_hashes") == 1 for f in result.findings)


# ------------------------------------------------------------------ #
# ClamAV
# ------------------------------------------------------------------ #
def test_clamscan_parses_found_and_errors(monkeypatch, tmp_path):
    _with_fake_tool(
        monkeypatch,
        tmp_path,
        "clamscan",
        'print("/tmp/eicar.txt: Eicar-Test-Signature FOUND")\n'
        'print("/tmp/locked.txt: Permission denied ERROR")\n',
    )
    target = tmp_path / "file.txt"
    target.write_text("data")
    adapter = ClamscanAdapter()
    assert adapter.validate_config({"target": str(target)}) == []
    assert "--" in adapter.build_arguments({"target": str(target)})
    result = adapter.run({"target": str(target)})
    assert {f["category"] for f in result.findings} == {"malware_signature", "tool_error"}
    assert result.findings[0]["observed_data"]["signature"] == "Eicar-Test-Signature"


# ------------------------------------------------------------------ #
# ExifTool
# ------------------------------------------------------------------ #
def test_exiftool_parses_json(monkeypatch, tmp_path):
    _with_fake_tool(
        monkeypatch,
        tmp_path,
        "exiftool",
        'import json; print(json.dumps([{"SourceFile": "/tmp/photo.jpg", "Make": "Acme", "PreviewImage": "HUGE"}]))',
    )
    target = tmp_path / "photo.jpg"
    target.write_bytes(b"jpeg")
    adapter = ExifToolAdapter()
    assert adapter.version_args == ("-ver",)
    result = adapter.run({"target": str(target)})
    assert result.status == AdapterStatus.COMPLETED
    assert result.findings[0]["observed_data"]["metadata_fields"]["Make"] == "Acme"
    assert "PreviewImage" not in result.findings[0]["observed_data"]["metadata_fields"]


def test_exiftool_handles_bad_json():
    assert ExifToolAdapter().parse_output("not json", "") == []


# ------------------------------------------------------------------ #
# Strings
# ------------------------------------------------------------------ #
def test_strings_bounds_output(monkeypatch, tmp_path):
    _with_fake_tool(monkeypatch, tmp_path, "strings", 'for i in range(50): print(f"line_{i}")')
    target = tmp_path / "blob.bin"
    target.write_bytes(b"data")
    adapter = StringsAdapter()
    assert adapter.validate_config({"target": str(target), "min_length": 999}) != []
    assert adapter.validate_config({"target": str(target), "min_length": 4, "max_lines": 5}) == []
    argv = adapter.build_arguments({"target": str(target), "min_length": 6})
    assert argv[:3] == ["strings", "-n", "6"]
    result = adapter.run({"target": str(target), "max_lines": 5})
    assert len(result.findings) == 5


# ------------------------------------------------------------------ #
# Tcpdump (offline only)
# ------------------------------------------------------------------ #
def test_tcpdump_parses_packets(monkeypatch, tmp_path):
    _with_fake_tool(
        monkeypatch,
        tmp_path,
        "tcpdump",
        'print("12:00:00.000000 IP 192.0.2.1.443 > 198.51.100.5.54321: Flags [S], seq 1")',
    )
    pcap = tmp_path / "cap.pcap"
    pcap.write_bytes(b"pcap")
    adapter = TcpdumpAdapter()
    assert adapter.validate_config({"capture_file": str(pcap), "filter": "tcp;rm"}) != []
    assert adapter.validate_config({"capture_file": str(pcap), "filter": "tcp port 443"}) == []
    result = adapter.run({"capture_file": str(pcap), "max_packets": 10})
    assert result.findings[0]["observed_data"]["source_ip"] == "192.0.2.1"
    assert result.findings[0]["observed_data"]["destination_ip"] == "198.51.100.5"


# ------------------------------------------------------------------ #
# Journalctl
# ------------------------------------------------------------------ #
def test_journalctl_read_only_arguments():
    adapter = JournalctlAdapter()
    assert adapter.validate_config({"unit": "sshd.service;rm", "lines": 50}) != []
    assert adapter.validate_config({"unit": "sshd.service", "lines": 50}) == []
    argv = adapter.build_arguments({"unit": "sshd.service", "lines": 50})
    assert "--no-pager" in argv
    assert "--unit=sshd.service" in argv
    assert "-n" in argv
    assert not any("live" == a or "-f" == a for a in argv)


# ------------------------------------------------------------------ #
# Binwalk
# ------------------------------------------------------------------ #
def test_binwalk_signature_only():
    adapter = BinwalkAdapter()
    argv = adapter.build_arguments({"target": "/tmp/firmware.bin"})
    assert "-e" not in argv and "-M" not in argv
    findings = adapter.parse_output("0             0x0             JPEG image data\nnot a row\n", "")
    assert len(findings) == 1
    assert findings[0]["observed_data"]["offset"] == 0


# ------------------------------------------------------------------ #
# OpenSSL
# ------------------------------------------------------------------ #
def test_openssl_parses_certificate_fields():
    adapter = OpenSSLAdapter()
    argv = adapter.build_arguments({"cert_file": "/tmp/cert.pem"})
    assert argv[:2] == ["openssl", "x509"] and "-noout" in argv
    out = "Subject: CN=example.test\nIssuer: CN=CA\nNot Before: Jan  1 00:00:00 2026 GMT\nNot After : Jan  1 00:00:00 2027 GMT\n"
    findings = adapter.parse_output(out, "")
    assert len(findings) == 4
    assert findings[2]["observed_data"]["not_before"] == "Jan  1 00:00:00 2026 GMT"


# ------------------------------------------------------------------ #
# file & checksum
# ------------------------------------------------------------------ #
def test_file_type_adapter_real(tmp_path):
    sample = tmp_path / "hello.txt"
    sample.write_text("hello world\n", encoding="utf-8")
    adapter = FileTypeAdapter()
    if not adapter.is_available():
        pytest.skip("file executable not installed")
    result = adapter.run({"target": str(sample)})
    assert result.status == AdapterStatus.COMPLETED
    assert "text" in result.findings[0]["observed_data"]["description"].lower()


def test_hashsum_adapter_real(tmp_path):
    sample = tmp_path / "hello.txt"
    sample.write_text("hello", encoding="utf-8")
    adapter = HashsumAdapter()
    if not adapter.is_available():
        pytest.skip("sha256sum not installed")
    result = adapter.run({"target": str(sample), "algorithm": "sha256sum"})
    assert result.status == AdapterStatus.COMPLETED
    assert result.findings[0]["observed_data"]["digest"] == (
        "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"
    )
    assert result.adapter_name == "sha256sum"
    assert adapter.validate_config({"target": str(sample), "algorithm": "evil"}) != []


# ------------------------------------------------------------------ #
# Cancellation & timeout
# ------------------------------------------------------------------ #
def test_adapter_cancellation(monkeypatch, tmp_path):
    _with_fake_tool(monkeypatch, tmp_path, "strings", "import time; time.sleep(10)")
    target = tmp_path / "x.bin"
    target.write_bytes(b"data")
    result = StringsAdapter().run({"target": str(target)}, cancel=lambda: True)
    assert result.status == AdapterStatus.CANCELLED


# ------------------------------------------------------------------ #
# Tool Center dynamic form
# ------------------------------------------------------------------ #
def test_tool_center_dynamic_form(qapp):
    from sentinel.gui.tool_center_panel import ToolCenterPanel

    panel = ToolCenterPanel()
    try:
        assert panel.tools_table.rowCount() >= 25
        # Switch to an adapter with authorization + multiple fields.
        assert panel.select_tool("nmap")
        assert "nmap" in panel.cmd_preview.text()
        assert panel.auth_cb.isHidden() is False
        assert "target" in panel._field_widgets

        # Switch to a read-only adapter; auth checkbox must be hidden.
        assert panel.select_tool("sha256sum")
        assert panel.auth_cb.isHidden() is True
        assert "algorithm" in panel._field_widgets
        assert panel.cmd_preview.text().startswith("sha256sum")
    finally:
        panel.close()
        panel.deleteLater()
        qapp.processEvents()
