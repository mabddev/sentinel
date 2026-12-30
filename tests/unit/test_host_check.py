"""The check of this computer, malware signs, and the table of Windows checks."""

from __future__ import annotations

import json
import os
import sys
import zipfile

import pytest

from sentinel.core.database import init_database
from sentinel.modules.detection import DetectionService
from sentinel.modules.detection.log_rules import detect_in_events
from sentinel.modules.detection.sigma import Record, compile_rule
from sentinel.modules.detection.windows_table import _TABLE, match_table
from sentinel.modules.host import check, collect, malware
from sentinel.modules.host.webfiles import SHELL, web_shells
from sentinel.modules.logs.importer import LogImporter
from sentinel.modules.logs.preset import build_default_registry


@pytest.fixture
def service(tmp_path):
    db = tmp_path / "s.db"
    init_database(db)
    return DetectionService(db)


def _import(service, folder, items):
    path = folder / "pc snapshot.json"
    path.write_text(json.dumps(collect.describe("pc", items)), encoding="utf-8")
    evidence = LogImporter(build_default_registry(), service.db_path).import_file(path)
    assert evidence.parser_name == "sentinel.snapshot" and evidence.record_count == len(items)
    service.scan_logs(evidence.id)
    return {f["title"]: f for f in service.list_findings()}


def test_snapshot_findings(service, tmp_path):
    found = _import(service, tmp_path, [
        {"kind": "program", "name": "svchost.exe", "path": r"C:\Users\bob\svchost.exe", "command": "svchost.exe", "parent": "explorer.exe"},
        {"kind": "program", "name": "svchost.exe", "path": r"C:\Windows\System32\svchost.exe", "command": "svchost.exe -k x", "parent": "services.exe"},
        {"kind": "program", "name": "setup.exe", "path": r"C:\Users\bob\AppData\Local\Temp\setup.exe", "command": "", "signature": "Valid"},
        {"kind": "program", "name": "a.exe", "path": r"C:\Users\bob\AppData\Local\Temp\a.exe", "command": "", "signature": "NotSigned"},
        {"kind": "program", "name": "sh", "path": "/usr/bin/dash", "command": "sh", "parent": "php-fpm8.2"},
        {"kind": "autostart", "name": "backup", "command": "/tmp/.x/run", "where": "/etc/crontab"},
        {"kind": "autostart", "name": "logrotate", "command": "/usr/sbin/logrotate /etc/logrotate.conf", "where": "/etc/cron.d/x"},
        {"kind": "account", "name": "toor", "uid": "0", "admin": True}, {"kind": "account", "name": "root", "uid": "0", "admin": True},
        {"kind": "preload", "name": "/lib/x.so", "where": "/etc/ld.so.preload"},
        {"kind": "protection", "name": "SSH lets root log in with a password"},
        {"kind": "listening", "name": "nginx", "path": "/usr/sbin/nginx", "address": "0.0.0.0", "port": 443, "new": True},
        {"kind": "file", "name": "x.pdf.exe", "path": r"D:\x.pdf.exe", "sha256": "ab", "found": "Program disguised as a document", "severity": "high", "why": "w"},
    ])
    assert set(found) == {
        "svchost.exe runs outside the Windows folder", "a.exe runs from a temporary folder", "The web server runs a command window (sh)",
        "Suspicious program starts by itself: backup", "toor has the same rights as root", "A library is loaded into every program",
        "SSH lets root log in with a password", "Waits for connections since the clean state: nginx", "Program disguised as a document: x.pdf.exe",
    }
    assert found["Program disguised as a document: x.pdf.exe"]["observed_data"]["sha256"] == "ab"


def test_windows_answers_become_items():
    data = {
        "programs": [{"ProcessId": 5, "ParentProcessId": 1, "Name": "a.exe", "ExecutablePath": r"C:\a.exe", "CommandLine": "a"}],
        "services": {"Name": "S", "DisplayName": "Svc", "PathName": r"C:\s.exe", "StartName": "LocalSystem"},  # one entry comes without a list
        "connections": [{"L": "0.0.0.0", "LP": 80, "R": "0.0.0.0", "RP": 0, "S": "Listen", "P": 5}, {"L": "10.0.0.2", "LP": 5000, "R": "203.0.113.9", "RP": 443, "S": "Established", "P": 5}],
        "accounts": [{"Name": "bob", "Admin": True}], "firewall": [{"Name": "Public", "On": False}, {"Name": "Private", "On": True}],
        "defender": {"RealTime": False, "Mode": "Normal"}, "signatures": {r"C:\a.exe": "Valid"},
    }
    items = list(collect.windows_items(data))
    assert [i["kind"] for i in items] == ["program", "autostart", "listening", "connection", "account", "protection", "protection"]
    assert items[0]["signature"] == "Valid" and items[2]["name"] == "a.exe" and items[3]["remote"] == "203.0.113.9"
    assert list(collect.windows_items({})) == []


def test_linux_files_become_items(tmp_path):
    files = {
        "etc/crontab": "SHELL=/bin/sh\n# note\n17 * * * * root run-parts /etc/cron.hourly\n",
        "etc/systemd/system/x.service": "[Service]\nExecStart=/opt/x --serve\n",
        "root/.ssh/authorized_keys": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIabcdefghijklmnopqrstuvwx admin@pc\n",
        "etc/passwd": "root:x:0:0::/root:/bin/bash\nbob:x:1000:1000::/home/bob:/bin/bash\nwww-data:x:33:33::/:/usr/sbin/nologin\n",
        "etc/group": "sudo:x:27:bob\n", "etc/ssh/sshd_config": "#PermitRootLogin no\nPermitRootLogin yes\n",
        "proc/net/tcp": "  sl  local_address rem_address   st\n   0: 0100007F:1F90 00000000:0000 0A 0:0 0:0 0 0 0 12345 1\n   1: 0200000A:D431 097100CB:01BB 01 0:0 0:0 0 0 0 9 1\n",
        "proc/42/status": "Name:\tnginx\nPPid:\t1\nUid:\t33\t33\t33\t33\n", "proc/42/cmdline": "nginx\0-g\0",
    }
    for name, text in files.items():
        path = tmp_path / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8", newline="\n")
    items = {}
    for item in collect.linux_items(tmp_path):
        items.setdefault(item["kind"], []).append(item)
    assert items["program"][0]["command"] == "nginx -g"
    assert (items["listening"][0]["address"], items["listening"][0]["port"]) == ("127.0.0.1", 8080)
    assert (items["connection"][0]["remote"], items["connection"][0]["remote_port"]) == ("203.0.113.9", 443)
    assert [a["command"] for a in items["autostart"]] == ["17 * * * * root run-parts /etc/cron.hourly", "/opt/x --serve"]
    assert [(a["name"], a["admin"]) for a in items["account"]] == [("root", True), ("bob", True)]
    assert items["key"][0]["name"] == "admin@pc" and items["protection"][0]["name"] == "SSH lets root log in with a password"


def test_only_changes_are_marked():
    clean = [{"kind": "autostart", "name": "Update 1.2", "command": r"C:\u\1.2\u.exe", "where": "Service"}, {"kind": "account", "name": "bob", "admin": False}]
    items = [{"kind": "autostart", "name": "Update 1.3", "command": r"C:\u\1.3\u.exe", "where": "Service"}, {"kind": "account", "name": "bob", "admin": True},
             {"kind": "connection", "name": "x", "remote": "203.0.113.9"}]
    collect.compare(items, clean)
    assert [bool(i.get("new")) for i in items] == [False, True, False]  # a new version is normal, new rights are not


def test_malware_signs(tmp_path, monkeypatch):
    (tmp_path / "invoice.pdf.exe").write_bytes(b"MZ" + bytes(100))
    (tmp_path / "photo.jpg").write_bytes(b"MZ" + bytes(90))
    (tmp_path / "tool.exe").write_bytes(b"MZ" + bytes(80))
    (tmp_path / "listed.exe").write_bytes(b"MZ" + bytes(70))
    (tmp_path / "notes.txt").write_text("Remember to buy milk.")
    (tmp_path / "READ_ME.txt").write_text("All of your files are encrypted. Pay with bitcoin to get the decryptor.")
    with zipfile.ZipFile(tmp_path / "plan.docm", "w") as z:
        z.writestr("word/vbaProject.bin", "x")
    known = malware.inspect(tmp_path / "listed.exe")["sha256"]
    asked = []
    monkeypatch.setattr(malware, "_in_registry", lambda sha1: asked.append(sha1) or sha1 == malware.inspect(tmp_path / "tool.exe")["sha1"])
    found = {i["name"]: i["found"] for i in malware.scan(malware.candidates([tmp_path]), {known})}
    assert found == {
        "invoice.pdf.exe": "Program disguised as a document", "photo.jpg": "Program disguised as a document", "tool.exe": "Known malware",
        "listed.exe": "Known malware", "READ_ME.txt": "Ransom note", "plan.docm": "Document with macros",
    }
    assert len(asked) == 3  # documents and listed files are never looked up
    asked.clear()
    assert "tool.exe" not in {i["name"] for i in malware.scan(malware.candidates([tmp_path]), online=False)} and not asked


def test_web_shells(tmp_path):
    assert SHELL.search('exec($_GET["x"])') and not SHELL.search('$name = htmlspecialchars($_GET["name"]); echo $name;')
    page = tmp_path / "uploads" / "a.php"
    page.parent.mkdir()
    page.write_text("<?php echo 'a page that is long enough to be a program'; ?>")
    (tmp_path / "index.php").write_text("<?php echo 'a page that is long enough to be a program'; ?>")
    assert [os.path.basename(p) for p, _why in web_shells([str(tmp_path)])] == ["a.php"]


def test_check_scans_logs_and_compares(service, tmp_path, monkeypatch):
    items = [{"kind": "program", "name": "a", "path": "/usr/bin/a", "command": "a"}]

    def snapshot(clean=None, cancel=None):
        current = [dict(i) for i in items]
        if clean:
            collect.compare(current, clean["items"])
        return collect.describe("pc", current)

    web = tmp_path / "access.log"
    web.write_text('203.0.113.7 - - [01/Jan/2026:10:00:00 +0000] "GET /?q=1%20union%20select%201 HTTP/1.1" 200 5 "-" "x"\n')
    monkeypatch.setattr(check, "take_snapshot", snapshot)
    monkeypatch.setattr(check, "_suspects", lambda items, cancel: [])
    monkeypatch.setattr(check, "_windows_logs", lambda folder, notes: iter(()))
    monkeypatch.setattr(check, "SYSTEM_LOGS", {})
    monkeypatch.setattr(check, "_WEB_LOGS", (str(web),))
    monkeypatch.setattr(check.shutil, "which", lambda name: None)
    checks = tmp_path / "checks"
    first = check.check_computer(service, checks)
    assert (first.events, first.serious, first.compared) == (1, 1, False) and "SQL injection" in first.findings[0]["title"]
    check.remember_clean(checks, first.snapshot)

    items.append({"kind": "autostart", "name": "new", "command": "/opt/new", "where": "/etc/crontab"})
    monkeypatch.setattr(check, "_new_folder", lambda c: (c / "2099").mkdir(parents=True, exist_ok=True) or c / "2099")
    second = check.check_computer(service, checks)
    assert second.compared and "Starts by itself since the clean state: new" in {f["title"] for f in second.findings}
    assert not first.snapshot.exists() and len(service.list_findings()) == 2  # the earlier check was replaced

    service.set_status(second.findings[0]["finding_id"], "confirmed")
    monkeypatch.setattr(check, "_new_folder", lambda c: (c / "2100").mkdir(parents=True, exist_ok=True) or c / "2100")
    check.check_computer(service, checks)
    assert second.snapshot.exists()  # reviewed evidence stays


@pytest.mark.skipif(sys.platform == "darwin", reason="lists little on macOS")
def test_this_computer_can_be_listed():
    snapshot = collect.take_snapshot()
    kinds = {i["kind"] for i in snapshot["items"]}
    assert "program" in kinds and "account" in kinds, snapshot["notes"]


def _event(event_id: str, source: str, **fields) -> dict:
    return {"id": 1, "timestamp": "2026-01-01T00:00:00+00:00", "source": source, "event_id": event_id, "source_ip": None, "username": "bob",
            "hostname": "pc", "message": "", "source_specific": json.dumps(fields), "line_number": None, "platform": "windows"}


@pytest.mark.parametrize(
    "event, title",
    [
        (_event("4738", "Security", TargetUserName="eve", UserAccountControl="%%2096"), "Password protection of eve was lowered"),
        (_event("4742", "Security", TargetUserName="pc$", AllowedToDelegateTo="cifs/dc"), "pc$ may now act for other users"),
        (_event("4742", "Security", TargetUserName="pc$", AllowedToDelegateTo="-"), None),
        (_event("5145", "Security", ShareName=r"\\*\IPC$", RelativeTargetName="winreg", IpAddress="10.0.0.9"), "Another computer used winreg on this one"),
        (_event("5145", "Security", ShareName=r"\\*\IPC$", RelativeTargetName="winreg", IpAddress="127.0.0.1"), None),
        (_event("7040", "System", param1="Windows Event Log", param2="auto start", param3="disabled"), "Service switched off: windows event log"),
        (_event("13", "Microsoft-Windows-Sysmon/Operational", TargetObject=r"HKU\x\SymbolicLinkValue", Details="Binary"), "Registry key redirected to another one"),
        (_event("13", "Microsoft-Windows-Sysmon/Operational", TargetObject=r"HKLM\SOFTWARE\Wow6432Node\Classes\SymbolicLinkValue", Details="Binary"), None),
        (_event("13", "Microsoft-Windows-Sysmon/Operational", TargetObject=r"HKLM\System\CurrentControlSet\Control\Print\Printers\SymbolicLinkValue", Details="Binary"), None),
        (_event("4657", "Security", ObjectName=r"\REGISTRY\MACHINE\Software\Policies\System", ObjectValueName="x", NewValue="1"), None),
        (_event("1", "Microsoft-Windows-Winsock-Catalog/x"), "Network library list was changed"),
        (_event("4", "Kernel-General", State="Stopped"), None),
    ],
)
def test_table_of_windows_checks(event, title):
    found = detect_in_events([event], scope="x")
    assert [f.title for f in found] == ([title] if title else [])


def test_table_is_complete():
    from sentinel.modules.detection.common import RULES

    assert all(c.rule_id in RULES and c.severity in ("high", "medium", "low") for c in _TABLE)
    assert match_table(type("E", (), {"event_id": "0", "source": "", "fields": {}})()) is None


def test_sigma_fields_compare_and_rename():
    def rule(category, detection):
        return compile_rule({"title": "t", "author": "Ann", "logsource": {"product": "windows", "category": category}, "detection": detection})

    same = rule("process_creation", {"s": {"Image|fieldref": "ParentImage"}, "condition": "s"})
    assert "Rule by Ann." in same.meaning  # the licence of the rules asks for it
    event = Record({"NewProcessName": r"C:\a.exe", "ParentProcessName": r"C:\A.exe"}, "", channel="Security", event_id="4688", platform="windows")
    assert same.applies_to(event) and same.matches(event)
    registry = rule("registry_set", {"s": {"TargetObject|startswith": "HKLM\\", "Details": "1"}, "condition": "s"})
    event = Record({"ObjectName": r"\REGISTRY\MACHINE\X", "ObjectValueName": "y", "NewValue": "1"}, "", channel="Security", event_id="4657", platform="windows")
    assert registry.applies_to(event) and registry.matches(event)


def test_check_from_the_window(qtbot, tmp_path, monkeypatch):
    from sentinel.core.config import ConfigService
    from sentinel.gui import main_window

    config = ConfigService(tmp_path / "settings.json")
    config.settings.database_path = str(tmp_path / "w.db")
    init_database(tmp_path / "w.db")
    window = main_window.MainWindow(config)
    qtbot.addWidget(window)
    snapshot = tmp_path / "pc snapshot.json"
    snapshot.write_text("{}")
    (tmp_path / "checks").mkdir()
    monkeypatch.setattr(main_window, "check_computer", lambda *a, **k: check.CheckResult(snapshot=snapshot, items=3, notes=["Not read: Security."]))
    monkeypatch.setattr(main_window.QMessageBox, "question", lambda *a: main_window.QMessageBox.Yes)
    buttons = window.dashboard.check_buttons
    window.dashboard.check_btn.click()
    assert not buttons["cancel"].isHidden() and not window.dashboard.check_btn.isEnabled()
    qtbot.waitUntil(lambda: "Nothing serious found" in window.dashboard.check_label.text(), timeout=5000)
    assert "Not read: Security." in window.dashboard.check_label.text() and window.dashboard.check_btn.isEnabled()
    buttons["clean"].click()
    assert (tmp_path / "checks" / "clean.json").exists()
    folder = tmp_path / "usb"
    folder.mkdir()
    (folder / "bill.pdf.exe").write_bytes(b"MZ" + bytes(9))
    monkeypatch.setattr(malware, "_in_registry", lambda sha1: False)
    window.check_folder(folder)
    qtbot.waitUntil(lambda: "1 suspicious file(s) among 1" in window.dashboard.check_label.text(), timeout=5000)
    assert not buttons["findings"].isHidden() and buttons["clean"].isHidden()
