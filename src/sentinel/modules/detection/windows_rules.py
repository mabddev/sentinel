"""Rules for Windows Security, Sysmon, Defender, and Remote Desktop events.

Each check looks at one event and returns a :class:`Match` when the event shows
a well-known attack technique.  The caller joins repeated matches.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, Callable, Optional

if TYPE_CHECKING:
    from sentinel.modules.detection.log_rules import LogEvent

_I = re.IGNORECASE


@dataclass
class Match:
    """What one event shows."""

    rule_id: str
    severity: str
    title: str
    explanation: str
    technique: Optional[tuple[str, str]] = None
    observed: dict[str, Any] = field(default_factory=dict)


def _name(path: str) -> str:
    return re.split(r"[\\/]", path.strip().strip('"'))[-1].lower()


def _number(value: str) -> int:
    try:
        return int(value, 0)
    except ValueError:
        return 0


# Programs of Windows and installed software open other processes all the time.
_TRUSTED_PLACE = re.compile(
    r"^(?:[a-z]:\\windows\\(?:system32|syswow64|winsxs|servicing|softwaredistribution|uus|systemapps|immersivecontrolpanel)\\"
    r"|[a-z]:\\windows\\(?:sysmon|explorer)\w*\.exe"
    r"|[a-z]:\\program files(?: \(x86\))?\\|[a-z]:\\programdata\\microsoft\\(?:windows defender|edgeupdate)\\|system$|<unknown)", _I)
_SCRIPT_HOSTS = {
    "powershell.exe", "pwsh.exe", "cmd.exe", "rundll32.exe", "regsvr32.exe", "mshta.exe", "wscript.exe", "cscript.exe", "taskmgr.exe",
}
_SHELLS = {
    "cmd.exe", "powershell.exe", "pwsh.exe", "wscript.exe", "cscript.exe", "mshta.exe", "rundll32.exe", "regsvr32.exe",
    "bitsadmin.exe", "certutil.exe",
}
_OFFICE = {"winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe", "mspub.exe", "visio.exe", "msaccess.exe", "eqnedt32.exe"}
_SERVERS = {
    "w3wp.exe", "httpd.exe", "nginx.exe", "php-cgi.exe", "sqlservr.exe", "mysqld.exe", "umworkerprocess.exe", "spoolsv.exe",
    *(f"tomcat{n}.exe" for n in ("", 7, 8, 9, 10)),
}
_LOGON_TOOLS = {"winlogon.exe", "utilman.exe", "sethc.exe", "osk.exe", "magnify.exe", "narrator.exe"}


def _trusted(image: str) -> bool:
    return bool(_TRUSTED_PLACE.match(image)) and _name(image) not in _SCRIPT_HOSTS


# --------------------------------------------------------------------------- #
# Programs
# --------------------------------------------------------------------------- #
def _process_started(e: LogEvent) -> Optional[Match]:
    f = e.fields
    image = str(f.get("Image") or f.get("NewProcessName") or "")
    parent = str(f.get("ParentImage") or f.get("ParentProcessName") or "")
    child, starter = _name(image), _name(parent)
    observed = {"program": image, "started_by": parent, "command": str(f.get("CommandLine") or "")[:500]}

    original = str(f.get("OriginalFileName") or "").lower().removesuffix(".mui")
    original = {"psexec.c": "psexec.exe", "psexesvc.exe": "psexesvc.exe"}.get(original, original)
    if original in _RENAMED and child and child not in (original, *_RENAMED[original]):
        return Match("SEN-L023", "high", f"{original} renamed to {child}", "A system tool runs under another name.", None, observed)

    if child not in _SHELLS:
        return None
    if starter in _OFFICE:
        return Match("SEN-L019", "high", f"{starter} started {child}", "Office documents should not start command tools.",
                     ("T1566.001", "Spearphishing Attachment"), observed)
    if starter in _SERVERS and not (starter == "spoolsv.exe" and child in ("regsvr32.exe", "rundll32.exe")):  # printer setup
        return Match("SEN-L019", "high", f"{starter} started {child}", "A server program should not open a command tool.",
                     ("T1190", "Exploit Public-Facing Application"), observed)
    if starter in ("mshta.exe", "hh.exe", "wscript.exe", "cscript.exe") and child in ("cmd.exe", "powershell.exe", "pwsh.exe", "mshta.exe", "rundll32.exe"):
        return Match("SEN-L019", "high", f"{starter} started {child}", "A script or help file opened a command tool.",
                     ("T1204.002", "Malicious File"), observed)
    if starter in _LOGON_TOOLS and child in ("cmd.exe", "powershell.exe", "pwsh.exe"):
        return Match("SEN-L019", "high", f"{starter} started {child}", "A command window was opened from the logon screen.",
                     ("T1546.008", "Accessibility Features"), observed)
    if starter == "mmc.exe" and "-embedding" in str(f.get("ParentCommandLine") or "").lower():
        return Match("SEN-L019", "high", f"mmc.exe started {child}", "A command was started from another computer through DCOM.",
                     ("T1021.003", "Distributed Component Object Model"), observed)
    if starter == "wmiprvse.exe" and child in ("cmd.exe", "powershell.exe", "pwsh.exe", "mshta.exe", "rundll32.exe"):
        return Match("SEN-L019", "medium", f"wmiprvse.exe started {child}", "WMI started a command, possibly from another computer.",
                     ("T1047", "Windows Management Instrumentation"), observed)
    return None


# Original name -> other normal names
_RENAMED: dict[str, tuple[str, ...]] = {
    "cmd.exe": (), "powershell.exe": (), "pwsh.dll": ("pwsh.exe",), "rundll32.exe": (), "regsvr32.exe": (), "mshta.exe": (),
    "certutil.exe": (), "wmic.exe": (), "cscript.exe": (), "wscript.exe": (), "psexec.exe": ("psexec64.exe",),
    "psexesvc.exe": (), "procdump": ("procdump.exe", "procdump64.exe", "procdump64a.exe"),
}


def _process_opened(e: LogEvent) -> Optional[Match]:
    f = e.fields
    source, target = str(f.get("SourceImage") or ""), str(f.get("TargetImage") or "")
    access, trace = _number(str(f.get("GrantedAccess") or "0")), str(f.get("CallTrace") or "")
    observed = {"program": source, "target": target, "access": f.get("GrantedAccess")}
    injected = "UNKNOWN(" in trace
    if _name(target) == "lsass.exe" and access & 0x10 and (injected or not _trusted(source)):
        return Match("SEN-L016", "critical" if injected else "high", f"{_name(source)} read the memory of lsass.exe",
                     "lsass.exe keeps the passwords and keys of everyone who is logged in.",
                     ("T1003.001", "LSASS Memory"), observed)
    # create thread + write memory, requested by code that belongs to no file
    if injected and access & 0x22 == 0x22 and _name(source) != _name(target) and not _trusted(source):
        return Match("SEN-L017", "high", f"{_name(source)} can change {_name(target)}",
                     "Code that belongs to no file opened another program with the right to change it.", None, observed)
    return None


def _remote_thread(e: LogEvent) -> Optional[Match]:
    source, target = str(e.fields.get("SourceImage") or ""), str(e.fields.get("TargetImage") or "")
    if _trusted(source) or _name(source) == _name(target):
        return None
    severity = "critical" if _name(target) == "lsass.exe" else "high"
    return Match("SEN-L017", severity, f"{_name(source)} ran code inside {_name(target)}",
                 "A program started a thread inside another program.", None, {"program": source, "target": target})


# --------------------------------------------------------------------------- #
# Files, registry, and pipes
# --------------------------------------------------------------------------- #
_FILES = (
    (re.compile(r"\\[^\\]*lsass[^\\]*\.(?:dmp|zip|rar|7z)$|\\mimilsa\.log$|\\(?:sqldmpr|coredump)\w*\.mdmp$", _I),
     "SEN-L016", "critical", "File with stolen passwords", ("T1003.001", "LSASS Memory")),
    (re.compile(r"\.kirbi$|\.ccache$", _I), "SEN-L016", "critical", "Exported Kerberos ticket", ("T1558", "Steal or Forge Kerberos Tickets")),
    (re.compile(r"(?<!\\windows\\ntds)\\ntds\.dit$", _I), "SEN-L016", "critical", "Copy of the domain password database", ("T1003.003", "NTDS")),
    (re.compile(r"\\start menu\\programs\\startup\\[^\\]+\.(?:exe|bat|cmd|vbs|vbe|js|jse|ps1|hta|scr|dll)$", _I),
     "SEN-L020", "high", "Program placed in the Startup folder", ("T1547.001", "Registry Run Keys / Startup Folder")),
)


def _file_created(e: LogEvent) -> Optional[Match]:
    path = str(e.fields.get("TargetFilename") or "")
    for pattern, rule_id, severity, title, technique in _FILES:
        if pattern.search(path):
            return Match(rule_id, severity, f"{title}: {_name(path)}", f"{_name(str(e.fields.get('Image') or 'A program'))} created {path}.",
                         technique, {"file": path, "program": e.fields.get("Image")})
    return None


_ODD_PROGRAM = re.compile(
    r"\\temp\\|\\users\\public\\|\\downloads\\|\\desktop\\|\\appdata\\(?!local\\(?:microsoft|programs|google|slack)\\)|\\perflogs\\"
    r"|\b(?:powershell|pwsh|mshta|wscript|cscript|rundll32|regsvr32|cmd)(?:\.exe)?\b|https?://", _I)
# (key, value that matters, rule, severity, title, technique)
_REGISTRY = (
    (re.compile(r"\\policies\\system\\EnableLUA$", _I), re.compile(r"0x0+\)?$"),
     "SEN-L009", "high", "User Account Control was switched off", ("T1548.002", "Bypass User Account Control")),
    (re.compile(r"\\Windows Defender\\.*Disable\w+$", _I), re.compile(r"0x0*1\)?$"),
     "SEN-L009", "high", "Microsoft Defender was weakened", None),
    (re.compile(r"(?:ms-settings|mscfile|exefile|\\Folder)\\shell\\(?:open|runas)\\command", _I), re.compile(r"\S"),
     "SEN-L020", "high", "Prepared a way around User Account Control", ("T1548.002", "Bypass User Account Control")),
    (re.compile(r"\\WDigest\\UseLogonCredential$", _I), re.compile(r"0x0*1\)?$"),
     "SEN-L016", "high", "Windows told to keep readable passwords", ("T1003.001", "LSASS Memory")),
    (re.compile(r"\\Image File Execution Options\\.+\\Debugger$|\\SilentProcessExit\\.+\\MonitorProcess$", _I), re.compile(r"\S"),
     "SEN-L020", "high", "Program attached to another program's start or end", ("T1546.012", "Image File Execution Options Injection")),
    (re.compile(r"\\Winlogon\\(?:Shell|Userinit)$", _I),
     re.compile(r"^(?!(?:[a-z]:\\windows\\system32\\)?userinit\.exe,?$|explorer\.exe$|\(empty\)$).+", _I),
     "SEN-L020", "high", "Program added to the Windows logon", ("T1547.004", "Winlogon Helper DLL")),
    (re.compile(r"\\CurrentVersion\\(?:Policies\\Explorer\\)?Run(?:Once)?(?:Ex)?\\", _I), _ODD_PROGRAM,
     "SEN-L020", "high", "Unusual program added to autostart", ("T1547.001", "Registry Run Keys / Startup Folder")),
    (re.compile(r"\\PowerShell\\.*\\ExecutionPolicy$", _I), re.compile(r"^(?:unrestricted|bypass)$", _I),
     "SEN-L009", "medium", "PowerShell script protection was lowered", ("T1059.001", "PowerShell")),
)


def _registry_set(e: LogEvent) -> Optional[Match]:
    key, value = str(e.fields.get("TargetObject") or ""), str(e.fields.get("Details") or "").strip()
    for key_pattern, value_pattern, rule_id, severity, title, technique in _REGISTRY:
        if key_pattern.search(key) and value_pattern.search(value):
            return Match(rule_id, severity, title, f"{key} was set to {value[:200]}.", technique,
                         {"registry_key": key, "value": value[:300], "program": e.fields.get("Image")})
    return None


_PIPES = (
    (re.compile(r"\\(?:msagent_|postex_|mojo_\d+_|msse-\d+-server|status_[0-9a-f]{2}$|kekeo|lsadump|cachedump|wceservicepipe|gsecdump)", _I),
     "high", "Attack tool's communication channel", ("T1559", "Inter-Process Communication")),
    (re.compile(r"-(?:stdin|stdout|stderr)$|\\(?:psexe[cs]vc|paexec|remcom_com|csexec)", _I),
     "medium", "Remote command tool in use", ("T1021.002", "SMB/Windows Admin Shares")),
)


def _pipe(e: LogEvent) -> Optional[Match]:
    name = str(e.fields.get("PipeName") or "")
    for pattern, severity, title, technique in _PIPES:
        if pattern.search(name):
            return Match("SEN-L021", severity, title, f"The named pipe {name} was used.", technique,
                         {"pipe": name, "program": e.fields.get("Image")})
    return None


# --------------------------------------------------------------------------- #
# Security log, Defender, Remote Desktop
# --------------------------------------------------------------------------- #
_REPLICATION = re.compile(r"1131f6a[ad]-9c07-11d1-f79f-00c04fc2dcd2|89e95b76-444d-4c62-991a-0facbeda640c", _I)


def _directory_access(e: LogEvent) -> Optional[Match]:
    user = str(e.fields.get("SubjectUserName") or "")
    if user.endswith("$") or not _REPLICATION.search(str(e.fields.get("Properties") or "")):
        return None  # domain controllers copy the directory from each other
    return Match("SEN-L016", "critical", f"{user} copied passwords from the domain (DCSync)",
                 "A user account asked for the data that only domain controllers exchange.", ("T1003.006", "DCSync"), {"username": user})


def _object_access(e: LogEvent) -> Optional[Match]:
    program = str(e.fields.get("ProcessName") or "")
    if not str(e.fields.get("ObjectName") or "").lower().endswith("\\lsass.exe") or _trusted(program):
        return None
    if not _number(str(e.fields.get("AccessMask") or "0")) & 0x10:
        return None
    return Match("SEN-L016", "high", f"{_name(program) or 'A program'} read the memory of lsass.exe",
                 "lsass.exe keeps the passwords and keys of everyone who is logged in.", ("T1003.001", "LSASS Memory"), {"program": program})


def _share_access(e: LogEvent) -> Optional[Match]:
    share, target = str(e.fields.get("ShareName") or "").upper(), str(e.fields.get("RelativeTargetName") or "")
    observed = {"source_ip": e.ip or None, "share": share, "file": target}
    if share.endswith(("\\ADMIN$", "\\C$")) and re.search(r"\.(?:exe|dll|bat|cmd|ps1|vbs|scr)$", target, _I):
        if _number(str(e.fields.get("AccessMask") or "0")) & 0x2:
            return Match("SEN-L021", "high", f"{_name(target)} copied to this computer over {share[3:].strip(chr(92))}",
                         "A program was written through an administrator share.", ("T1570", "Lateral Tool Transfer"), observed)
    if share.endswith("\\IPC$") and (match := next((p for p in _PIPES if p[0].search("\\" + target)), None)):
        return Match("SEN-L021", match[1], match[2], f"The named pipe {target} was used over the network.", match[3], observed)
    return None


def _logon(e: LogEvent) -> Optional[Match]:
    kind = str(e.fields.get("LogonType") or "")
    if kind == "10" and (e.ip.startswith("127.") or e.ip == "::1"):
        return _tunnel(e, e.ip)
    if kind == "9" and str(e.fields.get("LogonProcessName") or "").strip().lower() == "seclogo":
        return Match("SEN-L022", "medium", "Login with someone else's credentials",
                     "New credentials were used only for network access. Pass-the-hash tools do this, and so does runas /netonly.",
                     ("T1550.002", "Pass the Hash"), {"username": e.fields.get("TargetOutboundUserName") or e.user or None})
    return None


def _tunnel(_e: LogEvent, address: str) -> Match:
    return Match("SEN-L022", "high", "Remote Desktop login through a tunnel",
                 f"The login came from {address}, this computer itself, so another program forwarded it.",
                 ("T1572", "Protocol Tunneling"), {"address": address})


def _rdp_login(e: LogEvent) -> Optional[Match]:
    address = str(e.fields.get("Param3") or "")
    return _tunnel(e, address) if address.startswith("127.") or address == "::1" else None


def _ticket(e: LogEvent) -> Optional[Match]:
    f = e.fields
    service, weak = str(f.get("ServiceName") or ""), _number(str(f.get("TicketEncryptionType") or "0")) in (0x17, 0x18)
    if not weak or _number(str(f.get("Status") or "0")):
        return None
    user = str(f.get("TargetUserName") or "").split("@")[0]
    observed = {"username": user, "service": service, "source_ip": e.ip.removeprefix("::ffff:") or None}
    if e.event_id == "4768" and str(f.get("PreAuthType") or "") == "0":
        return Match("SEN-L016", "high", f"Password of {user} can be cracked offline (AS-REP roasting)",
                     "A login ticket was given out without checking the password first.", ("T1558.004", "AS-REP Roasting"), observed)
    if e.event_id == "4769" and service and not service.endswith("$") and service.lower() != "krbtgt" and not user.endswith("$"):
        return Match("SEN-L016", "medium", f"Weakly encrypted ticket for {service}",
                     "Attackers ask for such tickets to crack the service's password offline. Old software does it too.",
                     ("T1558.003", "Kerberoasting"), observed)
    return None


def _malware(e: LogEvent) -> Optional[Match]:
    threat = str(e.fields.get("Threat Name") or "malware")
    severe = str(e.fields.get("Severity Name") or "").lower() in ("severe", "high")
    return Match("SEN-L018", "high" if severe else "medium", f"Microsoft Defender found {threat}",
                 f"It was found in {str(e.fields.get('Path') or 'an unknown place')[:300]}.", None,
                 {"threat": threat, "file": str(e.fields.get("Path") or "")[:500], "username": e.fields.get("Detection User")})


# (event ID, part of the log's name) -> check
_CHECKS: dict[str, tuple[tuple[str, Callable[[Any], Optional[Match]]], ...]] = {
    "1": (("sysmon", _process_started),),
    "8": (("sysmon", _remote_thread),),
    "10": (("sysmon", _process_opened),),
    "11": (("sysmon", _file_created),),
    "13": (("sysmon", _registry_set),),
    "17": (("sysmon", _pipe),),
    "18": (("sysmon", _pipe),),
    "4688": (("security", _process_started),),
    "4662": (("security", _directory_access),),
    "4656": (("security", _object_access),),
    "4663": (("security", _object_access),),
    "5145": (("security", _share_access),),
    "4624": (("security", _logon),),
    "4768": (("security", _ticket),),
    "4769": (("security", _ticket),),
    "1116": (("defender", _malware),),
    "1149": (("terminalservices", _rdp_login),),
}


def match_windows(event: LogEvent) -> Optional[Match]:
    """Return what a Windows event shows, or None."""
    for log_name, check in _CHECKS.get(event.event_id, ()):
        if log_name in event.source.lower():
            return check(event)
    return None


# Groups whose members control a computer or the domain, by the end of their SID
_PRIVILEGED = re.compile(r"-(?:512|518|519|520|544|548|549|550|551)$")


def event_severity(event: LogEvent, severity: str) -> str:
    """Adjust the severity of a fixed event ID by what it is about."""
    if event.event_id in ("4728", "4732", "4756"):
        sid = str(event.fields.get("TargetSid") or "")
        return severity if not sid or _PRIVILEGED.search(sid) else "low"
    if event.event_id in ("7045", "4697"):
        path = str(event.fields.get("ImagePath") or event.fields.get("ServiceFileName") or "")
        if _ODD_PROGRAM.search(path) or re.search(r"%comspec%|\\\\127\.0\.0\.1\\|admin\$", path, _I):
            return "high"
        return "low" if re.search(r"system32\\(?:drivers|driverstore)\\|\\svchost\.exe\b|\\windows defender\\|\.sys$", path, _I) else severity
    return severity
