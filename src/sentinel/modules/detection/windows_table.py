"""Checks for Windows events that are described by a table instead of code.

A line names the events, what their fields must and must not contain, and what
that means.  Severity follows how rarely the same thing happens without an attack.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, Mapping, Optional

from sentinel.modules.detection.windows_common import ODD_FOLDER, Match, name_of

if TYPE_CHECKING:
    from sentinel.modules.detection.log_rules import LogEvent

_ODD = ODD_FOLDER.pattern
_REMOTE = r"^(?!$|-$|127\.|::1$|fe80::|::ffff:127\.|LOCAL$)"
_PERSON = r"^(?!$|-$|SYSTEM$|LOCAL SERVICE$|NETWORK SERVICE$|ANONYMOUS LOGON$|DWM-|UMFD-)[^$]+$"
_QUIET = r"\\(?:notepad|calc|mshta|wscript|cscript|regsvr32|rundll32|msbuild|installutil|cmstp|hh|certutil|eqnedt32|bitsadmin|wmic)\.exe$"
_LIVING_OFF = r"\b(?:powershell|pwsh|mshta|wscript|cscript|rundll32|regsvr32|certutil|bitsadmin)(?:\.exe)?\b"


@dataclass(frozen=True)
class Check:
    """One line of the table."""

    log: str
    events: str
    where: Mapping[str, str]
    rule_id: str
    severity: str
    title: str  # {Field} is replaced by the file name in that field
    explanation: str
    technique: tuple[str, str]
    unless: Mapping[str, str] = ()  # type: ignore[assignment]


_TABLE = (
    # --- Accounts and rights ------------------------------------------------ #
    Check("security", "4738", {"UserAccountControl": r"%%20(?:89|96)|%%2091"}, "SEN-L011", "medium", "Password protection of {TargetUserName} was lowered",
          "The account no longer needs a password, or its password can be cracked offline.", ("T1098", "Account Manipulation")),
    Check("security", "4738 4742", {"AllowedToDelegateTo": r"^(?!-?$)."}, "SEN-L011", "high", "{TargetUserName} may now act for other users",
          "Delegation lets an account log in to other services as anyone.", ("T1098", "Account Manipulation")),
    Check("security", "4724", {"SubjectUserName": _PERSON, "TargetSid": r"-50[02]$"}, "SEN-L011", "high", "Password of {TargetUserName} was reset",
          "This is a built-in account whose password rarely changes.", ("T1098", "Account Manipulation")),
    Check("security", "4648", {"SubjectUserName": _PERSON, "ProcessName": _ODD + "|" + _LIVING_OFF}, "SEN-L022", "medium",
          "{ProcessName} logged in with another account", "A program that anyone could have placed there used a second account's password.",
          ("T1078", "Valid Accounts")),
    Check("security", "4648", {"SubjectUserName": _PERSON, "TargetServerName": r"^(?!localhost$|-?$)."}, "SEN-L022", "low",
          "Another account was used to reach {TargetServerName}", "Someone typed other credentials to log in to another computer.",
          ("T1021", "Remote Services"), {"ProcessName": r"\\(?:svchost|lsass|taskhostw?)\.exe$"}),
    Check("security", "4673 4674", {"PrivilegeList": r"SeDebugPrivilege|SeTcbPrivilege|SeLoadDriverPrivilege", "ProcessName": _ODD}, "SEN-L024", "medium",
          "{ProcessName} asked for powerful rights", "The program lies in a folder that users can write to and wants to control others.",
          ("T1134", "Access Token Manipulation")),
    Check("security", "4704", {"PrivilegeList": r"Se(?:Debug|Tcb|LoadDriver|Impersonate|Backup|Restore|TakeOwnership|EnableDelegation)Privilege"}, "SEN-L011", "medium",
          "An account was given powerful rights", "The right allows it to take over the computer.", ("T1098", "Account Manipulation")),
    # Not a certificate log of its own: the certificate service writes to Security.
    Check("security", "4886 4887", {"Attributes": r"\bsan:"}, "SEN-L016", "high", "Certificate requested in another name",
          "The request names its own user, which gives a login as that user when the template is weak.", ("T1649", "Steal or Forge Authentication Certificates")),
    # --- Files, shares, and settings ---------------------------------------- #
    Check("security", "4663 4656", {"ObjectName": r"\\config\\(?:sam|security)$|\\ntds\.dit$|\\microsoft\\(?:protect|credentials|vault)\\|\\(?:login data|logins\.json|key4\.db)$"},
          "SEN-L016", "medium", "{ProcessName} opened stored passwords ({ObjectName})", "Only Windows and the browser itself normally read this file.",
          ("T1555", "Credentials from Password Stores"),
          {"ProcessName": r"\\(?:lsass|svchost|services|chrome|msedge|firefox|brave|opera|msmpeng|vssvc|searchindexer|searchprotocolhost|explorer)\.exe$|^-?$"}),
    Check("security", "5140", {"ShareName": r"\\(?:ADMIN|[A-Z])\$$", "IpAddress": _REMOTE, "SubjectUserName": _PERSON}, "SEN-L021", "low",
          "Administrator share opened from another computer", "Administrators do this, and so do attackers who spread.",
          ("T1021.002", "SMB/Windows Admin Shares")),
    Check("security", "5145", {"ShareName": r"\\IPC\$$", "RelativeTargetName": r"^(?:winreg|spoolss|efsrpc)$", "IpAddress": _REMOTE}, "SEN-L021", "medium",
          "Another computer used {RelativeTargetName} on this one", "The channel changes settings remotely or makes a server log in to an attacker.",
          ("T1021.002", "SMB/Windows Admin Shares")),
    Check("security", "5142", {"ShareName": r"."}, "SEN-L021", "medium", "New shared folder: {ShareName}", "Shared folders are used to spread and to collect data.",
          ("T1021.002", "SMB/Windows Admin Shares")),
    Check("security", "4950 4946 4947 4948", {"RuleName": r"."}, "SEN-L009", "low", "Firewall rule changed: {RuleName}", "Check that the rule is wanted.",
          ("T1562.004", "Disable or Modify System Firewall")),
    Check("firewall", "2004 2005 2071 2097", {"ApplicationPath": _ODD}, "SEN-L009", "medium", "Firewall opened for {ApplicationPath}",
          "The program lies in a folder that users can write to.", ("T1562.004", "Disable or Modify System Firewall")),
    # --- Services and tasks ------------------------------------------------- #
    Check("system", "7031 7034 7024", {"param1": r"event ?log|defender|sysmon|print spooler|remote desktop|security center"}, "SEN-L009", "medium",
          "Service stopped unexpectedly: {param1}", "Attacks on a service often crash it, and some do so to stop logging.", ("T1562.001", "Disable or Modify Tools")),
    Check("system", "7040", {"param1": r"event ?log|defender|sysmon|firewall|volume shadow|windows update", "param3": r"disabled"}, "SEN-L009", "medium",
          "Service switched off: {param1}", "It will not start again by itself.", ("T1562.001", "Disable or Modify Tools")),
    Check("taskscheduler", "129 200", {"Path": _ODD, }, "SEN-L012", "high", "Scheduled task ran {Path}", "The program lies in a folder that users can write to.",
          ("T1053.005", "Scheduled Task")),
    Check("taskscheduler", "200 201", {"ActionName": f"{_ODD}|{_LIVING_OFF}"}, "SEN-L012", "medium", "Scheduled task ran {ActionName}",
          "Tasks of attackers often start such programs.", ("T1053.005", "Scheduled Task"),
          {"TaskName": r"^\\Microsoft\\", "ActionName": r"\\appdata\\local\\(?:microsoft|google)\\|onedrive"}),
    Check("wmi-activity", "5857", {"ProviderPath": _ODD}, "SEN-L020", "high", "WMI loaded {ProviderPath}", "The library lies in a folder that users can write to.",
          ("T1546.003", "Windows Management Instrumentation Event Subscription")),
    Check("winsock-catalog", "1 2", {}, "SEN-L020", "low", "Network library list was changed", "Every program that uses the network loads the libraries in this list.",
          ("T1547", "Boot or Logon Autostart Execution")),
    Check("application", "1040 1042 11707", {"Data1 Data": r"^\s*(?:https?://|\\\\)|" + _ODD}, "SEN-L007", "low", "Setup package run from an unusual place",
          "Attackers use the Windows installer to run their own code.", ("T1218.007", "Msiexec"), {"Data1 Data": r"\\package cache\\|\\windows\\installer\\"}),
    Check("application", "1000", {"Data1 AppName Data": r"^(?:lsass|spoolsv)\.exe"}, "SEN-L017", "medium", "A protected part of Windows crashed",
          "Attacks on lsass.exe or the print service often make it crash.", ("T1068", "Exploitation for Privilege Escalation")),
    Check("printservice", "808", {}, "SEN-L024", "high", "Print service failed to load a library", "The print service was told to load a file that is not a printer driver.",
          ("T1068", "Exploitation for Privilege Escalation")),
    # --- Remote access ------------------------------------------------------ #
    Check("terminalservices", "20503 20504 20506 20508", {}, "SEN-L022", "medium", "Someone watched a Remote Desktop session",
          "Another user viewed or controlled the session.", ("T1563.002", "RDP Hijacking")),
    Check("rdpclient", "1024", {}, "SEN-L021", "low", "Remote Desktop used to reach another computer", "Check that the user meant to connect there.",
          ("T1021.001", "Remote Desktop Protocol")),
    Check("winrm", "6", {"connection": r"^(?!localhost|127\.|\[?::1).+"}, "SEN-L021", "low", "Remote PowerShell used to reach another computer",
          "Check that an administrator did this.", ("T1021.006", "Windows Remote Management")),
    # --- Blocked programs --------------------------------------------------- #
    Check("applocker", "8004 8007 8022 8025", {}, "SEN-L018", "medium", "AppLocker blocked {FilePath FullFilePath}", "The program is not on the list of allowed ones.",
          ("T1204", "User Execution")),
    Check("defender", "1006 1015 1121 1123 1127", {}, "SEN-L018", "high", "Microsoft Defender blocked an attack technique",
          "An attack surface or behaviour rule was triggered.", ("T1204", "User Execution")),
    Check("defender", "5010 5012 5013", {}, "SEN-L009", "medium", "Microsoft Defender protection changed", "Part of the scanning was switched off or tampered with.",
          ("T1562.001", "Disable or Modify Tools")),
    # --- PowerShell without script logging ---------------------------------- #
    Check("windows powershell", "400 600", {"HostApplication Data3 Data": r"-(?:e|en|enc|encodedcommand)\s+[A-Za-z0-9+/=]{20,}|downloadstring|frombase64string|-w(?:indowstyle)?\s+hid"},
          "SEN-L007", "high", "PowerShell started with a hidden command", "The command is encoded, hidden, or fetched from the internet.", ("T1059.001", "PowerShell")),
    # --- Sysmon ------------------------------------------------------------- #
    Check("sysmon", "2", {"Image": _ODD + "|" + _LIVING_OFF}, "SEN-L008", "medium", "{Image} changed the date of a file", "Attackers do this to make new files look old.",
          ("T1070.006", "Timestomp"), {"Image": r"\\(?:chrome|msedge|firefox|onedrive\w*|setup|update\w*|\w*install\w*)\.(?:exe|tmp)$"}),
    Check("sysmon", "3", {"Image": _ODD, "Initiated": r"true", "DestinationIp": r"^(?!127\.|10\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.|169\.254\.|2[2-5]\d\.|f[ef]|::1$|0:0:0:0:0:0:0:1$)"},
          "SEN-L026", "medium", "{Image} connected to the internet", "The program lies in a folder that users can write to.", ("T1071", "Application Layer Protocol")),
    Check("sysmon", "4", {"State": r"stopped"}, "SEN-L009", "low", "Sysmon was stopped", "Nothing is recorded while it is off.", ("T1562.001", "Disable or Modify Tools")),
    Check("sysmon", "9", {"Image": f"{_ODD}|{_LIVING_OFF}"}, "SEN-L016", "high", "{Image} read the disk directly", "This gets around file protection, for example to copy passwords.",
          ("T1006", "Direct Volume Access")),
    Check("sysmon", "10", {"SourceImage": _ODD, "CallTrace": r"UNKNOWN\(", "TargetImage": r"\\windows\\"}, "SEN-L017", "medium",
          "Hidden code in {SourceImage} opened {TargetImage}", "The code belongs to no file on disk.", ("T1055", "Process Injection")),
    Check("sysmon", "12 13 14", {"TargetObject": r"\\SymbolicLinkValue$"}, "SEN-L024", "high", "Registry key redirected to another one",
          "A link in the registry can trick Windows into changing protected settings.", ("T1068", "Exploitation for Privilege Escalation"),
          {"TargetObject": r"\\WOW6432Node\\|^HKU\\[^\\]+\\Software\\Classes\\Sym|\\Control\\(?:Print\\Printers|Video\\[^\\]+\\\d+)\\Sym"}),  # links that Windows makes itself
    Check("sysmon", "12", {"EventType": r"delete", "TargetObject": r"\\TaskCache\\Tree\\.+|\\Services\\(?:WinDefend|EventLog|Sysmon\w*)$|\\RunMRU$|\\Safeboot\\"}, "SEN-L008", "medium",
          "Registry traces or protection were deleted", "It hides a task, clears history, or removes a protection service.", ("T1112", "Modify Registry"),
          {"TargetObject": r"\\TaskCache\\Tree\\Microsoft\\"}),
    Check("sysmon", "22", {"Image": _QUIET, "QueryName": r"\."}, "SEN-L026", "medium", "{Image} looked up an internet address",
          "This program normally has no reason to use the network.", ("T1071.004", "DNS")),
    Check("sysmon", "23 26", {"TargetFilename": r"\.evtx$|\\prefetch\\.*\.pf$|\\ConsoleHost_history\.txt$"}, "SEN-L008", "medium", "Traces deleted: {TargetFilename}",
          "The file shows what ran on this computer.", ("T1070.004", "File Deletion"), {"Image": r"\\svchost\.exe$"}),
)

_COMPILED: dict[str, list[tuple[Check, list, list]]] = {}
for _check in _TABLE:
    _parts = [[(name.split(), re.compile(pattern, re.IGNORECASE)) for name, pattern in dict(rules).items()] for rules in (_check.where, _check.unless)]
    for _number in _check.events.split():
        _COMPILED.setdefault(_number, []).append((_check, *_parts))


def _value(fields: Mapping[str, Any], names: list[str]) -> str:
    return next((str(fields[n]) for n in names if fields.get(n)), "")


def match_table(event: LogEvent) -> Optional[Match]:
    """Return what the event shows according to the table, or None."""
    checks = _COMPILED.get(event.event_id)
    if not checks:
        return None
    source = event.source.lower()
    for check, where, unless in checks:
        if check.log not in source:
            continue
        if all(p.search(_value(event.fields, n)) for n, p in where) and not any(p.search(_value(event.fields, n)) for n, p in unless):
            title = re.sub(r"\{([^}]+)\}", lambda m: name_of(_value(event.fields, m[1].split()))[:80] or "a program", check.title)
            seen = {name: _value(event.fields, names)[:300] for names, _pattern in where for name in names[:1]}
            return Match(check.rule_id, check.severity, title, check.explanation, check.technique, {**seen, "username": event.user or None})
    return None
