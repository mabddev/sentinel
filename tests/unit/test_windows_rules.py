"""Rules for Windows events, and the download of the Sigma rules."""

from __future__ import annotations

import io
import json
import zipfile

import pytest

from sentinel.core.config import ConfigService
from sentinel.core.database import init_database
from sentinel.modules.detection import detect_in_events, rulebook
from sentinel.modules.intelligence import feeds
from sentinel.modules.intelligence.web import WebError

SYSMON = "Microsoft-Windows-Sysmon/Operational"
SYSTEM32 = "C:\\Windows\\System32\\"
RUN_KEY = "HKU\\S\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\x"
REPLICATION = "{1131f6aa-9c07-11d1-f79f-00c04fc2dcd2}"


def _event(row: int, event_id: str, source: str, fields: dict, message: str = "") -> dict:
    fields = dict(fields)
    return {
        "id": row, "timestamp": f"2026-01-01T00:00:{row:02d}+00:00", "platform": "windows", "source": source, "event_type": "",
        "event_id": event_id, "source_ip": fields.pop("ip", None), "username": fields.pop("user", None), "hostname": "pc1",
        "message": message, "line_number": None, "source_specific": json.dumps(fields),
    }


@pytest.mark.parametrize(
    "rule_id, event_id, source, fields",
    [
        ("SEN-L016", "10", SYSMON, {"SourceImage": "C:\\Users\\a\\x.exe", "TargetImage": SYSTEM32 + "lsass.exe", "GrantedAccess": "0x1010"}),
        ("SEN-L016", "4662", "Security", {"SubjectUserName": "bob", "Properties": REPLICATION}),
        ("SEN-L016", "4769", "Security", {"ServiceName": "sql", "TicketEncryptionType": "0x17", "TargetUserName": "bob@X", "Status": "0x0"}),
        ("SEN-L016", "11", SYSMON, {"TargetFilename": "C:\\Temp\\lsass.dmp"}),
        ("SEN-L017", "8", SYSMON, {"SourceImage": "C:\\Users\\a\\x.exe", "TargetImage": SYSTEM32 + "notepad.exe"}),
        ("SEN-L018", "1116", "Microsoft-Windows-Windows Defender/Operational", {"Threat Name": "Trojan:Test", "Severity Name": "Severe"}),
        ("SEN-L019", "1", SYSMON, {"Image": SYSTEM32 + "cmd.exe", "ParentImage": "C:\\Office\\WINWORD.EXE"}),
        ("SEN-L019", "4688", "Security", {"NewProcessName": SYSTEM32 + "cmd.exe", "ParentProcessName": SYSTEM32 + "inetsrv\\w3wp.exe"}),
        ("SEN-L020", "13", SYSMON, {"TargetObject": RUN_KEY, "Details": "C:\\Users\\a\\AppData\\Roaming\\x.exe"}),
        ("SEN-L021", "5145", "Security", {"ShareName": "\\\\*\\ADMIN$", "RelativeTargetName": "x.exe", "AccessMask": "0x2", "ip": "10.0.0.9"}),
        ("SEN-L022", "4624", "Security", {"LogonType": "10", "ip": "127.0.0.1", "user": "bob"}),
        ("SEN-L023", "1", SYSMON, {"Image": "C:\\Temp\\calc2.exe", "OriginalFileName": "PowerShell.EXE", "ParentImage": "x.exe"}),
    ],
)
def test_attacks(rule_id, event_id, source, fields):
    [finding] = detect_in_events([_event(n, event_id, source, fields) for n in (1, 2)], scope="s")
    assert finding.detection_rule == rule_id and finding.observed_data["events"] == 2  # repeats are joined


@pytest.mark.parametrize(
    "event_id, source, fields",
    [
        ("10", SYSMON, {"SourceImage": SYSTEM32 + "svchost.exe", "TargetImage": SYSTEM32 + "lsass.exe", "GrantedAccess": "0x1410"}),
        ("8", SYSMON, {"SourceImage": SYSTEM32 + "csrss.exe", "TargetImage": SYSTEM32 + "cmd.exe"}),
        ("4662", "Security", {"SubjectUserName": "DC1$", "Properties": REPLICATION}),
        ("1", SYSMON, {"Image": SYSTEM32 + "cmd.exe", "OriginalFileName": "Cmd.Exe", "ParentImage": "C:\\Windows\\explorer.exe"}),
        ("1", SYSMON, {"Image": SYSTEM32 + "regsvr32.exe", "ParentImage": SYSTEM32 + "spoolsv.exe"}),
        ("13", SYSMON, {"TargetObject": RUN_KEY, "Details": "C:\\Program Files\\X\\x.exe"}),
        ("10", "Application", {"TargetImage": "lsass.exe", "GrantedAccess": "0x1fffff"}),
    ],
)
def test_normal_activity(event_id, source, fields):
    assert detect_in_events([_event(1, event_id, source, fields)], scope="s") == []


def test_severity_depends_on_what_changed():
    found = detect_in_events([
        _event(1, "7045", "System", {"ServiceName": "a", "ImagePath": "C:\\Windows\\System32\\drivers\\a.sys"}),
        _event(2, "7045", "System", {"ServiceName": "b", "ImagePath": "%COMSPEC% /c echo x"}),
        _event(3, "4732", "Security", {"TargetUserName": "Users", "TargetSid": "S-1-5-32-545"}),
        _event(4, "4732", "Security", {"TargetUserName": "Administrators", "TargetSid": "S-1-5-32-544"}),
    ], scope="s")
    assert [f.severity for f in found] == ["low", "high", "low", "high"]


def test_pam_failures_count_once():
    pam = "Jun 14 15:16:01 web sshd(pam_unix)[1]: authentication failure; logname= uid=0 tty=ssh ruser= rhost=203.0.113.4  user=root"
    ssh = "Jun 14 15:16:01 web sshd[1]: Failed password for root from 203.0.113.4 port 22 ssh2"
    for lines in ([pam] * 10, [pam, ssh] * 10):
        [finding] = detect_in_events([_event(n, "", "sshd", {}, line) for n, line in enumerate(lines, 1)], scope="s")
        assert finding.observed_data["failed_logins"] == 10


def test_core_sigma_rules_are_downloaded_once(tmp_path, qtbot, monkeypatch):
    from sentinel.gui.main_window import MainWindow

    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w") as z:
        z.writestr("rules/a.yml", "title: Test rule\nid: 1\nlogsource: {product: windows}\n"
                                  "detection: {s: {EventID: 1}, condition: s}\nlevel: high\n")

    def no_lists(_url, **_kwargs):
        raise WebError("offline")

    monkeypatch.setattr(rulebook, "fetch", lambda _url, **_kwargs: archive.getvalue())
    monkeypatch.setattr(feeds, "fetch", no_lists)
    db = tmp_path / "s.db"
    init_database(db)
    config = ConfigService(tmp_path / "settings.json")
    config.settings.database_path = str(db)
    window = MainWindow(config)
    qtbot.addWidget(window)
    window._update_lists()
    qtbot.waitUntil(lambda: config.settings.sigma_downloaded and not window.threat_intel_panel.current_task, timeout=10000)
    assert [r.title for r in window.detection.rules().sigma] == ["Test rule"]
    window.close()
