"""Rules for command lines, registry values, files, and requests from other computers.  Each has an example that fits and one that does not."""

from __future__ import annotations

import json
import time

import pytest

from sentinel.modules.detection.command_table import _TABLE, match_command_line
from sentinel.modules.detection.common import RULES
from sentinel.modules.detection.log_rules import detect_in_events
from sentinel.modules.detection.windows_common import Match, stronger

SYSMON, SECURITY = "Microsoft-Windows-Sysmon/Operational", "Security"


def found(event_id: str, source: str, **fields) -> list[str]:
    event = {"id": 1, "timestamp": "2026-01-01T00:00:00+00:00", "source": source, "event_id": event_id, "source_ip": fields.get("IpAddress"), "username": "bob",
             "hostname": "pc", "message": "", "source_specific": json.dumps(fields), "line_number": None, "platform": "windows"}
    return [f.title for f in detect_in_events([event], scope="x")]


def command(text: str):
    return match_command_line(type("E", (), {"fields": {"CommandLine": text}, "user": "bob"})())


@pytest.mark.parametrize("line, title", [
    ("netsh.exe wlan show profile name=home key=clear", "Wi-Fi passwords were shown"),
    ("netsh.exe wlan show profile name=home", None),
    ('"C:\\Windows\\System32\\cmdkey.exe" /list', "Saved logins were listed"),
    ("nltest.exe /domain_trusts", "The domain was explored"),
    ("net group \"Domain Admins\" /domain", "Administrators were listed"),
    ("net localgroup administrators bob /add", None),
    ("whoami.exe /priv", "Someone checked their own rights"),
    ("sc.exe \\\\srv1 create x binPath= c:\\x.exe", "Service set up on another computer"),
    ("schtasks.exe /create /tn a /tr \"powershell -c x\" /sc daily", "Scheduled task runs an unusual program"),
    ("schtasks.exe /Create /TN update /XML C:\\Users\\u\\AppData\\Local\\Temp\\task.xml /F", None),
    ("sc.exe failure DbxSvc reset= 3600 actions= restart/5000", None),
    ("sc.exe failure DbxSvc command= c:\\x.exe actions= run/5000", "Rights or recovery of a service were changed"),
    ("conhost.exe --headless --width 214 --signal 0x2f8 --server 0x2f0", None),
    ("sc.exe stop eventlog", "Protection or logging was stopped"),
    ("fltmc.exe unload SysmonDrv", "Logging was switched off"),
    ("n^o^t^e^p^a^d x.txt","Command that hides what it does"),
    ("7z.exe a -pSecret out.7z C:\\data", "Files packed with a password"),
    ("notepad.exe C:\\notes.txt", None),
    ("", None),
])
def test_command_lines(line, title):
    match = command(line)
    assert (match.title if match else None) == title


def test_command_table_is_complete_and_fast():
    assert all(rule in RULES and severity in ("high", "medium", "low") for _pattern, rule, severity, _title, _technique in _TABLE)
    started = time.perf_counter()
    for words in ("pwsh -w ", "schtasks /create /tr ", "reg query ", "cmd timeout & ", "certutil -url ", "%a:~1%", "a^"):
        command((words * 4000)[:20000])
    assert time.perf_counter() - started < 5  # a line made to be slow must not stop a scan


@pytest.mark.parametrize("target, value, title", [
    (r"HKLM\System\CurrentControlSet\Control\Lsa\Security Packages", "a b", "Library added to the Windows login service"),
    (r"HKLM\System\CurrentControlSet\Control\Lsa\RunAsPPL", "DWORD (0x00000000)", "Protection of passwords was switched off"),
    (r"HKLM\System\CurrentControlSet\Control\Lsa\RunAsPPL", "DWORD (0x00000001)", None),
    (r"HKLM\System\CurrentControlSet\Services\WinDefend\Start", "DWORD (0x00000004)", "Protection or logging was set not to start"),
    (r"HKLM\System\CurrentControlSet\Services\WinDefend\Start", "DWORD (0x00000002)", None),
    (r"HKLM\System\CurrentControlSet\Services\TermService\Parameters\ServiceDll", r"C:\Users\x\r.dll", "Remote Desktop service was replaced"),
    (r"HKLM\System\CurrentControlSet\Services\TermService\Parameters\ServiceDll", r"%SystemRoot%\System32\termsrv.dll", None),
])
def test_registry(target, value, title):
    assert found("13", SYSMON, TargetObject=target, Details=value, Image=r"C:\Windows\regedit.exe") == ([title] if title else [])


@pytest.mark.parametrize("path, title", [
    (r"C:\Windows \System32\a.dll", "File in a fake Windows folder"),
    (r"C:\temp1\sam.save", "Copy of stored Windows passwords"),
    (r"C:\Users\b\Documents\WindowsPowerShell\profile.ps1", "Script that PowerShell runs at every start"),
    (r"C:\Users\b\Documents\notes.txt", None),
])
def test_files(path, title):
    titles = found("11", SYSMON, TargetFilename=path, Image=r"C:\Windows\explorer.exe")
    assert any(t.startswith(title) for t in titles) if title else titles == []


@pytest.mark.parametrize("event_id, source, fields, title", [
    ("5145", SECURITY, {"ShareName": r"\\*\IPC$", "RelativeTargetName": "lsarpc_efs", "IpAddress": "10.0.0.9"}, "Another computer used lsarpc_efs on this one"),
    ("5145", SECURITY, {"ShareName": r"\\*\IPC$", "RelativeTargetName": "lsarpc_efs", "IpAddress": "127.0.0.1"}, None),
    ("4742", SECURITY, {"TargetUserName": "DC1$", "SubjectUserName": "ANONYMOUS LOGON", "PasswordLastSet": "1/1/2026"}, "Password of computer dc1$ was reset without a login"),
    ("4742", SECURITY, {"TargetUserName": "DC1$", "SubjectUserName": "DC1$", "PasswordLastSet": "1/1/2026"}, None),
    ("22", SYSMON, {"QueryName": "abc.ngrok.io", "Image": r"C:\Users\b\x.exe"}, "x.exe looked up a tunnel or file sharing site"),
    ("22", SYSMON, {"QueryName": "abc.ngrok.io", "Image": r"C:\Program Files\Mozilla Firefox\firefox.exe"}, None),
    ("22", SYSMON, {"QueryName": "notngrok.io", "Image": r"C:\Users\b\x.exe"}, None),
])
def test_other_events(event_id, source, fields, title):
    assert found(event_id, source, **fields) == ([title] if title else [])


def test_the_more_serious_result_is_kept():
    low, high = (Match("SEN-L007", severity, severity, "", ("T1", "x"), {}) for severity in ("low", "high"))
    assert stronger(low, high) is high and stronger(high, low) is high and stronger(None, low) is low and stronger(low, None) is low and stronger(None, None) is None
