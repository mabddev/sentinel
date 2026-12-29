"""Tests for the forensic and inspection adapters and safe tool launching."""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import sys

import pytest

from sentinel.modules.adapters import executables
from sentinel.modules.adapters.base import AdapterStatus, BaseAdapter
from sentinel.modules.adapters.capinfos_adapter import CapinfosAdapter
from sentinel.modules.adapters.clamscan_adapter import ClamscanAdapter
from sentinel.modules.adapters.gitleaks_adapter import GitleaksAdapter
from sentinel.modules.adapters.gpg_adapter import GpgVerifyAdapter
from sentinel.modules.adapters.hashsum_adapter import HashsumAdapter
from sentinel.modules.adapters.mmls_adapter import MmlsAdapter
from sentinel.modules.adapters.readelf_adapter import ReadelfAdapter
from sentinel.modules.adapters.ssdeep_adapter import SsdeepAdapter
from sentinel.modules.adapters.sshkeygen_adapter import SshKeygenAdapter
from sentinel.modules.adapters.suricata_adapter import SuricataAdapter
from sentinel.modules.adapters.volatility_adapter import VolatilityAdapter
from sentinel.modules.adapters.wevtutil_adapter import WevtutilAdapter


class PythonAdapter(BaseAdapter):
    """Runs the current interpreter, so launching is tested on every OS."""

    executable_name = sys.executable
    success_exit_codes = (0, 1)

    def build_arguments(self, config):
        return [self.executable_name, "-c", config["code"]]

    def parse_output(self, stdout, stderr):
        return [{"stdout": stdout}]


# ------------------------------------------------------------------ #
# Launching
# ------------------------------------------------------------------ #
def test_run_uses_success_exit_codes():
    adapter = PythonAdapter()
    assert adapter.run({"code": "raise SystemExit(1)"}).status == AdapterStatus.COMPLETED
    assert adapter.run({"code": "raise SystemExit(2)"}).status == AdapterStatus.FAILED
    assert ClamscanAdapter.success_exit_codes == (0, 1)


def test_run_survives_undecodable_output_and_closed_stdin():
    code = "import sys; sys.stdout.buffer.write(b'ok\\xff' + sys.stdin.buffer.read())"
    result = PythonAdapter().run({"code": code}, timeout=30)
    assert result.status == AdapterStatus.COMPLETED
    assert result.stdout == "ok\ufffd"


def test_missing_tool_reports_not_found():
    class Missing(PythonAdapter):
        executable_name = "sentinel-no-such-tool"

    result = Missing().run({"code": ""})
    assert result.status == AdapterStatus.FAILED
    assert "not found" in result.error


@pytest.mark.skipif(os.name != "nt", reason="batch files are a Windows concern")
def test_batch_wrappers_are_refused(monkeypatch, tmp_path):
    (tmp_path / "ssdeep.cmd").write_text("@echo ran %1\n", encoding="utf-8")
    monkeypatch.setenv("PATH", str(tmp_path))
    adapter = SsdeepAdapter()
    assert adapter.is_available() is False
    assert "batch wrapper" in adapter.info.error
    with pytest.raises(PermissionError):
        executables.resolve_command(["ssdeep", "x"])


def test_install_hint_is_shown(monkeypatch):
    monkeypatch.setattr(executables, "find_executable", lambda name: None)
    assert "built into Windows" in WevtutilAdapter().info.error
    assert "package manager" in SsdeepAdapter().info.error


# ------------------------------------------------------------------ #
# Checksum output formats
# ------------------------------------------------------------------ #
def test_hashsum_parses_escaped_windows_path():
    digest = "ab" * 32
    adapter = HashsumAdapter()
    escaped = adapter.parse_output(f"\\{digest} *C:\\\\new\\\\a.txt\n", "")
    assert escaped[0]["observed_data"] == {"digest": digest, "file": r"C:\new\a.txt"}
    plain = adapter.parse_output(f"{digest}  /tmp/a.txt\n", "")
    assert plain[0]["observed_data"] == {"digest": digest, "file": "/tmp/a.txt"}
    assert adapter.parse_output("not a digest\n", "") == []


# ------------------------------------------------------------------ #
# Input validation shared by all file-based adapters
# ------------------------------------------------------------------ #
@pytest.mark.parametrize(
    "adapter_cls, key",
    [
        (CapinfosAdapter, "capture_file"),
        (GitleaksAdapter, "target"),
        (GpgVerifyAdapter, "signature_file"),
        (MmlsAdapter, "image_file"),
        (ReadelfAdapter, "target"),
        (SsdeepAdapter, "target"),
        (SshKeygenAdapter, "key_file"),
        (SuricataAdapter, "capture_file"),
        (VolatilityAdapter, "image_file"),
        (WevtutilAdapter, "evtx_file"),
    ],
)
def test_rejects_missing_files_and_option_injection(adapter_cls, key):
    adapter = adapter_cls()
    assert any("not found" in e for e in adapter.validate_config({key: "/no/such/file"}))
    assert any("option injection" in e for e in adapter.validate_config({key: "--evil"}))


# ------------------------------------------------------------------ #
# Parsers and arguments
# ------------------------------------------------------------------ #
def test_capinfos_summary():
    out = "File name:           /tmp/a.pcap\nNumber of packets:   12000\nFirst packet time:   1767000000.1\nSHA256:              abc\n"
    data = CapinfosAdapter().parse_output(out, "")[0]["observed_data"]
    assert data["Number of packets"] == "12000"
    assert data["First packet time"] == "1767000000.1"
    assert CapinfosAdapter().parse_output("", "") == []


def test_suricata_reads_only_alerts(tmp_path):
    adapter = SuricataAdapter()
    pcap = tmp_path / "a.pcap"
    pcap.write_bytes(b"x")
    out = tmp_path / "out"
    out.mkdir()
    cfg = {"capture_file": str(pcap), "output_dir": str(out), "rules_file": ""}
    assert adapter.validate_config(cfg) == []
    argv = adapter.build_arguments(cfg)
    assert argv == ["suricata", "-r", str(pcap), "-l", str(out)]  # never -i (live)

    alert = {
        "timestamp": "2026-01-01T00:00:00Z", "event_type": "alert", "src_ip": "192.0.2.1", "dest_ip": "198.51.100.2",
        "alert": {"signature": "TEST rule", "signature_id": 1, "severity": 1},
    }
    eve = out / "eve.json"
    eve.write_text(json.dumps({"event_type": "dns"}) + "\nbroken\n" + json.dumps(alert) + "\n", encoding="utf-8")
    findings = adapter._read_alerts(eve)
    assert len(findings) == 1
    assert findings[0]["severity"] == "high"
    assert findings[0]["observed_data"]["source_ip"] == "192.0.2.1"
    # Suricata appends, so a used directory must be refused.
    assert any("eve.json" in e for e in adapter.validate_config(cfg))


def test_gitleaks_never_reports_the_secret(tmp_path):
    adapter = GitleaksAdapter()
    argv = adapter.build_arguments({"target": str(tmp_path)})
    assert "--redact" in argv
    record = {"RuleID": "aws-key", "File": "a.env", "StartLine": 3, "Secret": "TOPSECRET", "Match": "k=TOPSECRET", "Line": "k=TOPSECRET"}
    findings = adapter.parse_output(json.dumps([record]), "")
    assert findings[0]["observed_data"]["line"] == 3
    assert "TOPSECRET" not in json.dumps(findings)
    assert adapter.parse_output("oops", "") == []


def test_ssdeep_parses_row():
    out = 'ssdeep,1.1--blocksize:hash:hash,filename\n3:AXGBicFlgVNhBGcL6wCrFQEv:AXGHsNhxLsr2C,"/tmp/a, b.txt"\n'
    findings = SsdeepAdapter().parse_output(out, "")
    assert len(findings) == 1
    assert findings[0]["observed_data"]["file"] == "/tmp/a, b.txt"


READELF_HARDENED = """ELF Header:
  Class:                             ELF64
  Type:                              DYN (Position-Independent Executable file)
  Machine:                           Advanced Micro Devices X86-64
  Entry point address:               0x1060

Program Headers:
  Type           Offset   VirtAddr           PhysAddr           FileSiz  MemSiz   Flg Align
  GNU_STACK      0x000000 0x0000000000000000 0x0000000000000000 0x000000 0x000000 RW  0x10
  GNU_RELRO      0x002db8 0x0000000000003db8 0x0000000000003db8 0x000248 0x000248 R   0x1

Dynamic section at offset 0x2dc8 contains 27 entries:
 0x0000000000000001 (NEEDED)             Shared library: [libc.so.6]
 0x000000000000001e (FLAGS)              BIND_NOW
 0x000000006ffffffb (FLAGS_1)            Flags: NOW PIE
"""


def test_readelf_hardening():
    header, hardening = ReadelfAdapter().parse_output(READELF_HARDENED, "")
    assert header["observed_data"]["libraries"] == ["libc.so.6"]
    assert hardening["severity"] == "info"
    assert hardening["observed_data"] == {"position_independent": True, "non_executable_stack": True, "relro": "full"}

    weak_text = (
        READELF_HARDENED.replace("DYN (Position-Independent Executable file)", "EXEC (Executable file)")
        .replace("RW  0x10", "RWE 0x10")
        .replace("GNU_RELRO", "NOTE     ")
    )
    weak = ReadelfAdapter().parse_output(weak_text, "")[1]
    assert weak["severity"] == "warning"
    assert weak["observed_data"] == {"position_independent": False, "non_executable_stack": False, "relro": "none"}
    assert ReadelfAdapter().parse_output("readelf: Error: Not an ELF file", "") == []


def test_mmls_partitions():
    out = (
        "DOS Partition Table\nOffset Sector: 0\nUnits are in 512-byte sectors\n\n"
        "      Slot      Start        End          Length       Description\n"
        "001:  -------   0000000000   0000002047   0000002048   Unallocated\n"
        "002:  000:000   0000002048   0000206847   0000204800   Linux (0x83)\n"
    )
    findings = MmlsAdapter().parse_output(out, "")
    assert [f["observed_data"]["description"] for f in findings] == ["Unallocated", "Linux (0x83)"]
    assert findings[1]["observed_data"]["size_bytes"] == 204800 * 512


def test_volatility_is_offline_and_plugin_limited(tmp_path):
    image = tmp_path / "mem.raw"
    image.write_bytes(b"x")
    adapter = VolatilityAdapter()
    argv = adapter.build_arguments({"image_file": str(image), "plugin": "windows.pslist"})
    assert "--offline" in argv
    assert adapter.validate_config({"image_file": str(image), "plugin": "windows.dumpfiles"}) != []
    out = 'Volatility 3 Framework 2.7.0\n[{"PID": 4, "ImageFileName": "System", "ExitTime": null, "__children": []}]'
    findings = adapter.parse_output(out, "")
    assert findings[0]["observed_data"] == {"PID": "4", "ImageFileName": "System"}
    assert adapter.parse_output("Unsatisfied requirement", "") == []


def test_gpg_statuses():
    adapter = GpgVerifyAdapter()
    assert "--no-auto-key-retrieve" in adapter.build_arguments({"signature_file": "a", "signed_file": "b"})
    good = adapter.parse_output("[GNUPG:] NEWSIG\n[GNUPG:] GOODSIG ABCD Test User <t@example.test>\n", "")
    assert [(f["severity"], f["observed_data"]["signer"]) for f in good] == [("info", "Test User <t@example.test>")]
    assert adapter.parse_output("[GNUPG:] BADSIG ABCD Test\n", "")[0]["severity"] == "high"
    assert adapter.parse_output("[GNUPG:] ERRSIG ABCD 1 10 00 123 9\n", "")[0]["observed_data"]["signer"] == ""


def test_sshkeygen_flags_weak_keys():
    out = "1024 SHA256:aaa old key (RSA)\n256 SHA256:bbb me@example.test (ED25519)\n1024 SHA256:ccc no comment (DSA)\n"
    findings = SshKeygenAdapter().parse_output(out, "")
    assert [f["severity"] for f in findings] == ["warning", "info", "warning"]
    assert findings[1]["observed_data"]["comment"] == "me@example.test"


def test_wevtutil_query_only_and_parsing(tmp_path):
    adapter = WevtutilAdapter()
    argv = adapter.build_arguments({"log_name": "System", "max_events": 5})
    assert argv == ["wevtutil", "qe", "System", "/c:5", "/rd:true", "/f:xml"]
    assert adapter.validate_config({"log_name": "System & calc"}) != []
    assert adapter.validate_config({"log_name": "System", "max_events": 0}) != []
    event = (
        "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='Test'/>"
        "<EventID>4625</EventID><Level>2</Level><TimeCreated SystemTime='2026-01-01T00:00:00Z'/>"
        "<Channel>Security</Channel><Computer>PC</Computer></System></Event>"
    )
    findings = adapter.parse_output(f"{event}\n<Event><broken></Event>\n{event}", "")
    assert len(findings) == 2
    assert findings[0]["severity"] == "high"
    assert findings[0]["observed_data"]["event_id"] == "4625"


# ------------------------------------------------------------------ #
# Real tools, when installed
# ------------------------------------------------------------------ #
def test_hashsum_matches_hashlib(tmp_path):
    adapter = HashsumAdapter()
    if not adapter.is_available():
        pytest.skip("sha256sum not installed")
    sample = tmp_path / "sample.bin"
    sample.write_bytes(b"\x00\xffdata")
    observed = adapter.run({"target": str(sample)}).findings[0]["observed_data"]
    assert observed == {"digest": hashlib.sha256(b"\x00\xffdata").hexdigest(), "file": str(sample)}


def test_sshkeygen_real(tmp_path):
    adapter = SshKeygenAdapter()
    if not adapter.is_available():
        pytest.skip("ssh-keygen not installed")
    key = tmp_path / "id_test"
    subprocess.run(
        [shutil.which("ssh-keygen"), "-q", "-t", "ed25519", "-N", "", "-C", "fixture", "-f", str(key)],
        check=True, stdin=subprocess.DEVNULL, timeout=30,
    )
    result = adapter.run({"key_file": f"{key}.pub"}, timeout=30)
    assert result.status == AdapterStatus.COMPLETED, result.stderr
    assert result.findings[0]["observed_data"]["type"] == "ED25519"


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="needs an ELF binary")
def test_readelf_real():
    adapter = ReadelfAdapter()
    if not adapter.is_available():
        pytest.skip("readelf not installed")
    result = adapter.run({"target": os.path.realpath(sys.executable)}, timeout=30)
    assert result.status == AdapterStatus.COMPLETED
    assert [f["category"] for f in result.findings] == ["elf_header", "elf_hardening"]
    assert result.findings[1]["observed_data"]["non_executable_stack"] is True


@pytest.mark.skipif(os.name != "nt", reason="wevtutil is Windows-only")
def test_wevtutil_real():
    result = WevtutilAdapter().run({"log_name": "System", "max_events": 3}, timeout=30)
    assert result.status == AdapterStatus.COMPLETED, result.stderr
    assert result.findings[0]["observed_data"]["channel"] == "System"
