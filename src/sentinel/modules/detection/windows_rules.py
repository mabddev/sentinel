"""Rules for Windows Security, Sysmon, Defender, PowerShell, and service events.

Each check looks at one event and returns a :class:`Match` when the event shows
a well-known attack technique.  The caller joins repeated matches.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import replace
from typing import TYPE_CHECKING, Any, Callable, Iterator, Optional, Union

from sentinel.modules.detection.command_table import match_command_line
from sentinel.modules.detection.process_rules import SERVERS, process_started
from sentinel.modules.detection.windows_common import ODD_FOLDER, Match, name_of, number, registry_path, registry_value, stronger
from sentinel.modules.detection.windows_table import TUNNELS_AND_HOSTS, match_table, table_screens

if TYPE_CHECKING:
    from sentinel.modules.detection.log_rules import LogEvent

_I = re.IGNORECASE
_UAC = ("T1548.002", "Bypass User Account Control")
_LSASS = ("T1003.001", "LSASS Memory")
_NTDS = ("T1003.003", "NTDS")

# Programs of Windows and installed software open other processes all the time.
_TRUSTED_PLACE = re.compile(
    r"^(?:[a-z]:\\windows\\(?:system32|syswow64|winsxs|servicing|softwaredistribution|uus|systemapps|immersivecontrolpanel)\\"
    r"|[a-z]:\\windows\\(?:sysmon|explorer)\w*\.exe"
    r"|[a-z]:\\program files(?: \(x86\))?\\|[a-z]:\\programdata\\microsoft\\(?:windows defender|edgeupdate)\\|system$|<unknown)", _I)
_SCRIPT_HOSTS = {
    "powershell.exe", "pwsh.exe", "cmd.exe", "rundll32.exe", "regsvr32.exe", "mshta.exe", "wscript.exe", "cscript.exe", "taskmgr.exe",
}
_FAKE_WINDOWS = re.compile(r"^[a-z]:\\windows \\", _I)
_SYSTEM_FOLDER = re.compile(r"^[a-z]:\\windows\\(?:system32|syswow64)\\[^\\]+$", _I)


def _trusted(image: str) -> bool:
    return bool(_TRUSTED_PLACE.match(image)) and name_of(image) not in _SCRIPT_HOSTS


# --------------------------------------------------------------------------- #
# Programs that touch other programs
# --------------------------------------------------------------------------- #
def _process_opened(e: LogEvent) -> Optional[Match]:
    f = e.fields
    source, target = str(f.get("SourceImage") or ""), str(f.get("TargetImage") or "")
    access, trace = number(f.get("GrantedAccess") or 0), str(f.get("CallTrace") or "")
    observed = {"program": source, "target": target, "access": f.get("GrantedAccess")}
    injected = "UNKNOWN(" in trace
    if name_of(target) == "lsass.exe" and access & 0x10 and (injected or not _trusted(source)):
        return Match("SEN-L016", "critical" if injected else "high", f"{name_of(source)} read the memory of lsass.exe",
                     "lsass.exe keeps the passwords and keys of everyone who is logged in.", _LSASS, observed)
    # create thread + write memory, requested by code that belongs to no file
    if injected and access & 0x22 == 0x22 and name_of(source) != name_of(target) and not _trusted(source):
        return Match("SEN-L017", "medium", f"{name_of(source)} can change {name_of(target)}",
                     "Code that belongs to no file opened another program with the right to change it. Some installers do this too.", None, observed)
    return None


def _remote_thread(e: LogEvent) -> Optional[Match]:
    source, target = str(e.fields.get("SourceImage") or ""), str(e.fields.get("TargetImage") or "")
    if (_trusted(source) and name_of(source) not in SERVERS) or name_of(source) == name_of(target):
        return None
    severity = "critical" if name_of(target) == "lsass.exe" else "high"
    return Match("SEN-L017", severity, f"{name_of(source)} ran code inside {name_of(target)}",
                 "A program started a thread inside another program.", None, {"program": source, "target": target})


def _tampering(e: LogEvent) -> Optional[Match]:
    image = str(e.fields.get("Image") or "")
    if _trusted(image) or str(e.fields.get("Type") or "").lower() == "image is locked for access":
        return None
    return Match("SEN-L017", "high", f"The code of {name_of(image)} was replaced while it started",
                 "The program in memory is not the one on disk.", ("T1055.012", "Process Hollowing"), {"program": image})


def _library_loaded(e: LogEvent) -> Optional[Match]:
    image, library = str(e.fields.get("Image") or ""), str(e.fields.get("ImageLoaded") or "")
    unsigned = str(e.fields.get("Signed") or "").lower() == "false"
    in_system = bool(_SYSTEM_FOLDER.match(image))
    observed = {"program": image, "library": library}
    hijack = ("T1574.001", "DLL")
    original = str(e.fields.get("OriginalFileName") or "").lower()
    if image.lower() == library.lower() and unsigned and ODD_FOLDER.search(image) and original.endswith(".exe") and original != name_of(image) \
            and "microsoft" in str(e.fields.get("Company") or "").lower():
        return Match("SEN-L023", "high", f"{name_of(image)} pretends to be {original}", "It carries the description of a Microsoft program but not its signature.",
                     ("T1036", "Masquerading"), observed)
    if _FAKE_WINDOWS.match(library):
        return Match("SEN-L024", "high", f"{name_of(library)} was loaded from a fake Windows folder", "The folder name has a space at its end to fool Windows.", _UAC, observed)
    if unsigned and (folder := re.match(r"^[a-z]:\\windows\\system32\\.+\\", image, _I)) and library.lower().startswith(folder[0].lower()) \
            and "\\" not in library[folder.end():] and library.lower().endswith(".dll"):
        return Match("SEN-L025", "high", f"{name_of(image)} loaded the unsigned library {name_of(library)} from its own folder",
                     "Files next to a Windows program are signed. This one was probably placed there.", hijack, observed)
    if not in_system or not library.lower().endswith((".dll", ".cpl", ".ocx")):
        return None
    if library.startswith("\\\\"):
        return Match("SEN-L025", "high", f"{name_of(image)} loaded {name_of(library)} from another computer",
                     "A Windows program ran code from a network share.", hijack, observed)
    if name_of(image) in ("rundll32.exe", "regsvr32.exe", "mmc.exe", "dllhost.exe") and not ODD_FOLDER.search(library):
        return None  # these load other people's code by design
    if unsigned and (ODD_FOLDER.search(library) or re.match(r"^[a-z]:\\programdata\\(?!microsoft\\)", library, _I)):
        return Match("SEN-L025", "high", f"{name_of(image)} loaded {name_of(library)} from an unusual folder",
                     "A Windows program ran unsigned code from a folder that users can write to.", hijack, observed)
    if unsigned and (_SYSTEM_FOLDER.match(library) or re.search(r"\\spool\\drivers\\", library, _I)):
        return Match("SEN-L025", "medium", f"{name_of(image)} loaded the unsigned library {name_of(library)}",
                     "Windows libraries are signed. An unsigned one in the system folder may have been planted.", hijack, observed)
    return None


def _driver_loaded(e: LogEvent) -> Optional[Match]:
    driver = str(e.fields.get("ImageLoaded") or "")
    if str(e.fields.get("Signed") or "").lower() != "false" and not ODD_FOLDER.search(driver):
        return None
    return Match("SEN-L025", "high", f"Unusual driver loaded: {name_of(driver)}", "The driver is unsigned or lies in a folder that users can write to.",
                 ("T1543.003", "Windows Service"), {"driver": driver})


_QUIET_ONLINE = {"notepad.exe", "calc.exe", "calculator.exe", "regsvr32.exe", "mshta.exe", "wscript.exe", "cscript.exe", "msbuild.exe",
                 "installutil.exe", "cmstp.exe", "hh.exe", "certutil.exe", "eqnedt32.exe", "spoolsv.exe", "dllhost.exe", "rundll32.exe"}


def _connection(e: LogEvent) -> Optional[Match]:
    f = e.fields
    image, port, address = str(f.get("Image") or ""), number(f.get("DestinationPort") or 0), str(f.get("DestinationIp") or "")
    program = name_of(image)
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return None
    if str(f.get("Initiated") or "true").lower() == "false":
        return None
    observed = {"program": image, "destination_ip": address, "port": port}
    if port == 3389 and ip.is_loopback:
        return Match("SEN-L022", "high", f"{program} forwards Remote Desktop", "The connection goes to this computer itself, as in a tunnel.",
                     ("T1572", "Protocol Tunneling"), observed)
    if ip.is_loopback or ip.is_multicast or ip.is_link_local:
        return None
    if program in _QUIET_ONLINE and not (program in ("rundll32.exe", "dllhost.exe", "spoolsv.exe") and (ip.is_private or port in (80, 443))):
        return Match("SEN-L026", "high" if program in ("notepad.exe", "calc.exe", "regsvr32.exe", "mshta.exe") else "medium",
                     f"{program} connected to {address}", "This program normally has no reason to use the network.",
                     ("T1071", "Application Layer Protocol"), observed)
    if port == 88 and program not in ("lsass.exe", "system", "") and not _trusted(image):
        return Match("SEN-L016", "high", f"{program} asked for Kerberos tickets", "Only Windows itself normally talks to the ticket service.",
                     ("T1558", "Steal or Forge Kerberos Tickets"), observed)
    if port in (135, 445, 5985, 5986) and program in ("powershell.exe", "pwsh.exe", "cmd.exe", "wmic.exe"):
        return Match("SEN-L021", "medium", f"{program} connected to {address} to control it",
                     "The port is used to run commands on another computer.", ("T1021", "Remote Services"), observed)
    return None


# --------------------------------------------------------------------------- #
# Files, registry, pipes, and WMI
# --------------------------------------------------------------------------- #
_PROGRAM_FILE = r"\.(?:exe|dll|bat|cmd|vbs|vbe|js|jse|ps1|hta|scr)"
_FILES = (
    (re.compile(r"\\[^\\]*lsass[^\\]*\.(?:dmp|zip|rar|7z)$|\\mimilsa\.log$|\\(?:sqldmpr|coredump)\w*\.mdmp$", _I),
     "SEN-L016", "critical", "File with stolen passwords", _LSASS),
    (re.compile(r"\.kirbi$|\.ccache$", _I), "SEN-L016", "critical", "Exported Kerberos ticket", ("T1558", "Steal or Forge Kerberos Tickets")),
    (re.compile(r"(?<!\\windows\\ntds)\\ntds\.dit$", _I), "SEN-L016", "critical", "Copy of the domain password database", _NTDS),
    (re.compile(r"\\start menu\\programs\\startup\\[^\\]+" + _PROGRAM_FILE + "$", _I),
     "SEN-L020", "high", "Program placed in the Startup folder", ("T1547.001", "Registry Run Keys / Startup Folder")),
    (re.compile(r"^[a-z]:\\.*[^\\]:[^\\:]+" + _PROGRAM_FILE + "$", _I),
     "SEN-L020", "high", "Program hidden behind another file", ("T1564.004", "NTFS File Attributes")),
    (re.compile(r"\\apppatch\\custom\\.*\.sdb$", _I), "SEN-L020", "high", "Patch that changes how programs start",
     ("T1546.011", "Application Shimming")),
    (re.compile(r"^[a-z]:\\windows \\", _I), "SEN-L024", "high", "File in a fake Windows folder", _UAC),
    (re.compile(r"\\(?:sam|security|system|ntds)\.(?:save|hive?|bak|dmp|sav)$", _I), "SEN-L016", "high", "Copy of stored Windows passwords",
     ("T1003.002", "Security Account Manager")),
    (re.compile(r"\\(?:word|excel)\\(?:startup|xlstart)\\[^\\]+\.(?:dotm|xl[asl]m?|xll|wll)$", _I), "SEN-L020", "medium", "Add-in that Office opens at every start",
     ("T1137", "Office Application Startup")),
    (re.compile(r"\\(?:windows)?powershell\\(?:v1\.0\\)?(?:microsoft\.\w+_)?profile\.ps1$", _I), "SEN-L020", "medium", "Script that PowerShell runs at every start",
     ("T1546.013", "PowerShell Profile")),
    (re.compile(r"\\spool\\drivers\\color\\.+\.(?:exe|dll|bat|ps1)$|\\windows\\(?:tasks|tracing|debug)\\.+\.(?:exe|dll|bat|ps1|vbs)$", _I), "SEN-L031", "high",
     "Program hidden in a Windows folder", ("T1036.005", "Match Legitimate Resource Name or Location")),
)


def _file_created(e: LogEvent) -> Optional[Match]:
    path, image = str(e.fields.get("TargetFilename") or ""), str(e.fields.get("Image") or "")
    observed = {"file": path, "program": image}
    for pattern, rule_id, severity, title, technique in _FILES:
        if pattern.search(path):
            return Match(rule_id, severity, f"{title}: {name_of(path)}", f"{name_of(image) or 'A program'} created {path}.", technique, observed)
    if name_of(image) in SERVERS and re.search(r"\.(?:aspx?|ashx|asmx|php\d?|jspx?|exe|dll|bat|ps1)$", path, _I) and "\\temporary asp.net files\\" not in path.lower():
        return Match("SEN-L004", "high", f"Web server created {name_of(path)}", "Attackers upload such files to control the server.",
                     ("T1505.003", "Web Shell"), observed)
    if image.lower() == "system" and re.search(_PROGRAM_FILE + "$", path, _I):
        return Match("SEN-L021", "medium", f"{name_of(path)} arrived over the network", "Another computer copied a program to this one.",
                     ("T1570", "Lateral Tool Transfer"), observed)
    if re.search(r"^[a-z]:\\windows\\(?:system32|syswow64)\\.*\.(?:dll|exe|sys)$", path, _I) and ODD_FOLDER.search(image):
        return Match("SEN-L025", "high", f"{name_of(image)} placed {name_of(path)} in the Windows folder",
                     "Windows may load the file in place of its own.", ("T1574.001", "DLL"), observed)
    return None


_RUNS_CODE = re.compile(r"\b(?:powershell|pwsh|mshta|wscript|cscript|rundll32|regsvr32|cmd)(?:\.exe)?\b|https?://", _I)
_ODD_PROGRAM = re.compile(f"{ODD_FOLDER.pattern}|{_RUNS_CODE.pattern}", _I)
_ANY = re.compile(r"\S")
_ON, _OFF = re.compile(r"0x0*1\)?$"), re.compile(r"0x0+\)?$")
_AUTOSTART = ("T1547.001", "Registry Run Keys / Startup Folder")
# (key, value that matters, rule, severity, title, technique)
_REGISTRY = (
    (re.compile(r"\\policies\\system\\(?:EnableLUA|ConsentPromptBehaviorAdmin)$", _I), _OFF,
     "SEN-L009", "high", "User Account Control was switched off", _UAC),
    (re.compile(r"\\Windows Defender\\.*Disable\w+$", _I), _ON, "SEN-L009", "high", "Microsoft Defender was weakened", None),
    (re.compile(r"\\Windows Defender\\Exclusions\\", _I), _ANY, "SEN-L009", "high", "Microsoft Defender was told to ignore something", None),
    (re.compile(r"(?:ms-settings|mscfile|exefile|\\Folder|Launcher\.SystemSettings|AppX82a6gwre4fdg3bt635tn5ctqjf8msdd2)\\shell\\(?:open|runas)\\command", _I),
     _ANY, "SEN-L024", "high", "Prepared a way around User Account Control", _UAC),
    (re.compile(r"^HK(?:U|CU).*\\App Paths\\(?:control|sdclt|cmmgr32)\.exe\\", _I), _ANY,
     "SEN-L024", "high", "Prepared a way around User Account Control", _UAC),
    (re.compile(r"^HK(?:U|CU)\\.*\\Environment\\(?:windir|systemroot)$", _I), _ANY,
     "SEN-L024", "high", "Prepared a way around User Account Control", _UAC),
    (re.compile(r"\\WDigest\\UseLogonCredential$", _I), _ON, "SEN-L016", "high", "Windows told to keep readable passwords", _LSASS),
    (re.compile(r"\\Image File Execution Options\\.+\\Debugger$|\\SilentProcessExit\\.+\\MonitorProcess$", _I), _ANY,
     "SEN-L020", "high", "Program attached to another program's start or end", ("T1546.012", "Image File Execution Options Injection")),
    (re.compile(r"\\Winlogon\\(?:Shell|Userinit)$", _I),
     re.compile(r"^(?!(?:[a-z]:\\windows\\system32\\)?userinit\.exe,?$|explorer\.exe$|\(empty\)$).+", _I),
     "SEN-L020", "high", "Program added to the Windows logon", ("T1547.004", "Winlogon Helper DLL")),
    (re.compile(r"\\CurrentVersion\\(?:Policies\\Explorer\\)?Run(?:Once)?(?:Ex)?\\$", _I), _ANY,
     "SEN-L020", "high", "Autostart entry with a hidden name", _AUTOSTART),
    (re.compile(r"\\CurrentVersion\\(?:Policies\\Explorer\\)?Run(?:Once)?(?:Ex)?\\", _I), _ODD_PROGRAM,
     "SEN-L020", "high", "Unusual program added to autostart", _AUTOSTART),
    (re.compile(r"\\Active Setup\\Installed Components\\.+\\StubPath$", _I), ODD_FOLDER,
     "SEN-L020", "high", "Unusual program added to autostart", ("T1547.014", "Active Setup")),
    (re.compile(r"\\Environment\\UserInitMprLogonScript$|\\Command Processor\\AutoRun$", _I), _ANY,
     "SEN-L020", "high", "Command added to every login or command window", ("T1037.001", "Logon Script (Windows)")),
    (re.compile(r"\\Control Panel\\Desktop\\SCRNSAVE\.EXE$", _I), ODD_FOLDER,
     "SEN-L020", "high", "Unusual program set as the screen saver", ("T1546.002", "Screensaver")),
    (re.compile(r"\\Windows\\AppInit_DLLs$|\\Session Manager\\AppCertDLLs\\", _I), re.compile(r"^(?!\(empty\)).+", _I),
     "SEN-L020", "high", "Library loaded into every program", ("T1546.010", "AppInit DLLs")),
    (re.compile(r"\\Microsoft\\NetSh\\", _I), ODD_FOLDER, "SEN-L020", "high", "Library added to netsh", ("T1546.007", "Netsh Helper DLL")),
    (re.compile(r"\\AppCompatFlags\\(?:Custom|InstalledSDB)\\", _I), _ANY,
     "SEN-L020", "medium", "Patch that changes how programs start", ("T1546.011", "Application Shimming")),
    (re.compile(r"^HK(?:U|CU).*\\CLSID\\\{[^}]+\}\\(?:InprocServer32|LocalServer32)\\\(Default\)$", _I), ODD_FOLDER,
     "SEN-L020", "medium", "Windows component replaced for one user", ("T1546.015", "Component Object Model Hijacking")),
    (re.compile(r"\\Services\\[^\\]+\\(?:ImagePath|Parameters\\ServiceDll)$", _I), re.compile(_ODD_PROGRAM.pattern + r"|%comspec%|\\\\127\.0\.0\.1\\|admin\$", _I),
     "SEN-L020", "high", "Service set to run an unusual program", ("T1543.003", "Windows Service")),
    (re.compile(r"\\UScheduler\\[^\\]+\\cmdLine$", _I), _ODD_PROGRAM,
     "SEN-L024", "high", "Update service told to run a command", ("T1068", "Exploitation for Privilege Escalation")),
    (re.compile(r"\\Print\\Printers\\.+\\CopyFiles\\.+\\Module$", _I), re.compile(r"^(?!.*\bmscms\.dll$).+", _I),
     "SEN-L024", "high", "Print service told to load a library", ("T1068", "Exploitation for Privilege Escalation")),
    (re.compile(r"\\GroupPolicy\\PendingGPOs\\Path\d+$", _I), _ANY,
     "SEN-L020", "high", "Settings file queued as a group policy", ("T1484.001", "Group Policy Modification")),
    (re.compile(r"\\SAM\\Domains\\Account\\Users\\Names\\[^\\]+\$\\", _I), _ANY,
     "SEN-L010", "high", "Hidden local account created", ("T1564.002", "Hidden Users")),
    (re.compile(r"\\LanmanServer\\Parameters\\NullSession(?:Pipes|Shares)$", _I), _ANY,
     "SEN-L009", "medium", "Access without a password was allowed", ("T1112", "Modify Registry")),
    (re.compile(r"\\Terminal Server\\fDenyTSConnections$", _I), _OFF, "SEN-L009", "medium", "Remote Desktop was switched on",
     ("T1021.001", "Remote Desktop Protocol")),
    (re.compile(r"\\Office\\.+\\Security\\(?:VBAWarnings|AccessVBOM)$", _I), _ON,
     "SEN-L009", "medium", "Office macro protection was lowered", ("T1112", "Modify Registry")),
    (re.compile(r"\\PowerShell\\.*\\ExecutionPolicy$", _I), re.compile(r"^(?:unrestricted|bypass)$", _I),
     "SEN-L009", "medium", "PowerShell script protection was lowered", ("T1059.001", "PowerShell")),
    (re.compile(r"\\Control\\Lsa\\(?:OSConfig\\)?(?:Security Packages|Notification Packages|Authentication Packages)$", _I), _ANY,
     "SEN-L020", "high", "Library added to the Windows login service", ("T1547.005", "Security Support Provider")),
    (re.compile(r"\\Control\\Lsa\\(?:DisableRestrictedAdmin|RunAsPPL|NoLMHash)$", _I), _OFF, "SEN-L009", "high", "Protection of passwords was switched off", _LSASS),
    (re.compile(r"\\Policies\\System\\LocalAccountTokenFilterPolicy$", _I), _ON, "SEN-L009", "medium", "Local administrators may control this computer remotely",
     ("T1112", "Modify Registry")),
    (re.compile(r"\\Winlogon\\SpecialAccounts\\UserList\\", _I), _OFF, "SEN-L010", "high", "Account hidden from the logon screen", ("T1564.002", "Hidden Users")),
    (re.compile(r"\\DNS\\Parameters\\ServerLevelPluginDll$", _I), _ANY, "SEN-L025", "high", "DNS server told to load an extra library", ("T1574.001", "DLL")),
    (re.compile(r"\\Services\\NTDS\\(?:LsaDbExtPt|DirectoryServiceExtPt)$|\\Microsoft\\Office test\\Special\\Perf|\\AMSI\\Providers\\"
                r"|\\Environment\\COR(?:ECLR)?_(?:ENABLE_PROFILING|PROFILER\w*)$|\\Terminal Server\\WinStations\\RDP-Tcp\\InitialProgram$", _I), _ANY,
     "SEN-L020", "high", "Setting that loads extra code was added", ("T1112", "Modify Registry")),
    (re.compile(r"\\TermService\\Parameters\\ServiceDll$", _I), re.compile(r"^(?!.*\\system32\\termsrv\.dll$).+", _I), "SEN-L009", "high",
     "Remote Desktop service was replaced", ("T1505.005", "Terminal Services DLL")),
    (re.compile(r"\\W32Time\\TimeProviders\\.+\\DllName$", _I), re.compile(r"^(?!.*\\(?:w32time|vmictimeprovider)\.dll$).+", _I), "SEN-L020", "high",
     "Library added to the time service", ("T1547.003", "Time Providers")),
    (re.compile(r"\\Print\\Monitors\\[^\\]+\\Driver$", _I), re.compile(r"[\\/]"), "SEN-L020", "high", "Library added to the print service",
     ("T1547.010", "Port Monitors")),
    (re.compile(r"\\PowerShell\\ScriptBlockLogging\\EnableScriptBlockLogging$|\\Windows Script\\Settings\\AmsiEnable$|\\\.NETFramework\\ETWEnabled$"
                r"|\\WINEVT\\Channels\\Microsoft-Windows-(?:Sysmon|PowerShell|Windows Defender|TaskScheduler)[^\\]*\\Enabled$"
                r"|\\WMI\\Autologger\\(?:EventLog-(?:Security|System|Application)|Defender\w+)\\Start$", _I), _OFF,
     "SEN-L009", "high", "Logging or script scanning was switched off", ("T1562.002", "Disable Windows Event Logging")),
    (re.compile(r"\\Services\\(?:EventLog|WinDefend|Sense|WdFilter|mpssvc|wscsvc|Sysmon\w*)\\Start$", _I), re.compile(r"0x0*4\)?$"),
     "SEN-L009", "high", "Protection or logging was set not to start", ("T1562.001", "Disable or Modify Tools")),
    (re.compile(r"^HK(?:U|CU).*\\CLSID\\\{[^}]+\}\\(?:ScriptletURL|TreatAs)(?:\\|$)", _I), _ANY, "SEN-L020", "high", "Windows component replaced for one user",
     ("T1546.015", "Component Object Model Hijacking")),
    (re.compile(r"\\Outlook\\(?:WebView\\\w+\\URL|Today\\UserDefinedUrl)$", _I), re.compile(r"https?://|\\\\", _I), "SEN-L020", "high",
     "Outlook opens a web page at start", ("T1137.004", "Outlook Home Page")),
    (re.compile(r"\\Terminal Services\\Shadow$", _I), re.compile(r"0x0*[24]\)?$"), "SEN-L009", "high", "Remote Desktop sessions can be watched without asking",
     ("T1563.002", "RDP Hijacking")),
    (re.compile(r"\\Policies\\System\\(?:DisableTaskMgr|DisableRegistryTools)$|\\Policies\\Microsoft\\Windows\\System\\DisableCMD$", _I), _ON,
     "SEN-L009", "medium", "Windows tools were locked for the user", ("T1112", "Modify Registry")),
    (re.compile(r"\\Internet Settings\\AutoConfigURL$", _I), re.compile(r"https?://", _I), "SEN-L026", "low", "Internet traffic sent through a proxy script",
     ("T1557", "Adversary-in-the-Middle")),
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
     "SEN-L021", "high", "Attack tool's communication channel", ("T1559", "Inter-Process Communication")),
    (re.compile(r"\\pipe\\(?:spoolss|srvsvc|lsarpc|efsrpc|netlogon|samr)$", _I),
     "SEN-L024", "high", "Fake Windows channel to steal SYSTEM rights", ("T1134.001", "Token Impersonation/Theft")),
    (re.compile(r"-(?:stdin|stdout|stderr)$|\\(?:psexe[cs]vc|paexec|remcom_com|csexec)", _I),
     "SEN-L021", "medium", "Remote command tool in use", ("T1021.002", "SMB/Windows Admin Shares")),
)


def _pipe(e: LogEvent) -> Optional[Match]:
    pipe = str(e.fields.get("PipeName") or "")
    for pattern, rule_id, severity, title, technique in _PIPES:
        if pattern.search(pipe):
            return Match(rule_id, severity, title, f"The named pipe {pipe} was used.", technique,
                         {"pipe": pipe, "program": e.fields.get("Image")})
    return None


def _wmi_subscription(e: LogEvent) -> Optional[Match]:
    text = e.text
    if "SCM Event Log" in text or re.search(r"\bdeleted\b", str(e.fields.get("Operation") or ""), _I):
        return None  # part of Windows
    return Match("SEN-L020", "high", "WMI set up to start something by itself", "A WMI subscription runs a program when an event happens, even after a restart.",
                 ("T1546.003", "Windows Management Instrumentation Event Subscription"), {"details": text.strip()[:500]})


# --------------------------------------------------------------------------- #
# Security log
# --------------------------------------------------------------------------- #
_REPLICATION = re.compile(r"1131f6a[ad]-9c07-11d1-f79f-00c04fc2dcd2|89e95b76-444d-4c62-991a-0facbeda640c", _I)


def _registry_edited(e: LogEvent) -> Optional[Match]:
    """Judge a change in the Security log like one that Sysmon saw."""
    f = e.fields
    return _registry_set(replace(e, fields={
        "TargetObject": registry_path(str(f.get("ObjectName") or ""), str(f.get("ObjectValueName") or "")),
        "Details": registry_value(str(f.get("NewValue") or ""), str(f.get("NewValueType") or "")),
        "Image": f.get("ProcessName"), **f,
    }))


def _directory_access(e: LogEvent) -> Optional[Match]:
    user = str(e.fields.get("SubjectUserName") or "")
    if user.endswith("$") or not _REPLICATION.search(str(e.fields.get("Properties") or "")):
        return None  # domain controllers copy the directory from each other
    return Match("SEN-L016", "critical", f"{user} copied passwords from the domain (DCSync)",
                 "A user account asked for the data that only domain controllers exchange.", ("T1003.006", "DCSync"), {"username": user})


_DIRECTORY_TRICKS = {
    "msds-allowedtoactonbehalfofotheridentity": ("Computer lets another account act for its users", ("T1098", "Account Manipulation")),
    "msds-keycredentiallink": ("Extra login key added to an account", ("T1098", "Account Manipulation")),
    "gpcmachineextensionnames": ("Group policy given new functions", ("T1484.001", "Group Policy Modification")),
    "mspki-certificate-name-flag": ("Certificate template was changed", ("T1649", "Steal or Forge Authentication Certificates")),
    "mspki-enrollment-flag": ("Certificate template was changed", ("T1649", "Steal or Forge Authentication Certificates")),
    "msds-allowedtodelegateto": ("An account may now act for other users", ("T1098", "Account Manipulation")),
    "scriptpath": ("Logon script of an account was changed", ("T1037.003", "Network Logon Script")),
    "gpcuserextensionnames": ("Group policy given new functions", ("T1484.001", "Group Policy Modification")),
}


def _directory_change(e: LogEvent) -> Optional[Match]:
    f = e.fields
    attribute, target = str(f.get("AttributeLDAPDisplayName") or "").lower(), str(f.get("ObjectDN") or "")
    observed = {"username": f.get("SubjectUserName"), "object": target, "attribute": attribute, "value": str(f.get("AttributeValue") or "")[:300]}
    value = str(f.get("AttributeValue") or "").lower()
    if attribute == "ntsecuritydescriptor" and re.match(r"dc=", target, _I) and "1131f6ad-9c07-11d1-f79f-00c04fc2dcd2" in value:
        return Match("SEN-L011", "medium", "Rights to copy domain passwords may have been given", "The rights of the whole domain were changed. Check who holds the right to replicate.",
                     ("T1222", "File and Directory Permissions Modification"), observed)
    if attribute == "serviceprincipalname" and str(f.get("ObjectClass") or "").lower() == "user" and "14674" in str(f.get("OperationType") or ""):
        return Match("SEN-L016", "medium", "User account turned into a service account", "This makes its password open to cracking.", ("T1558.003", "Kerberoasting"), observed)
    if attribute in _DIRECTORY_TRICKS:
        title, technique = _DIRECTORY_TRICKS[attribute]
        return Match("SEN-L011", "high", title, f"{target} was changed.", technique, observed)
    if "cn=adminsdholder," in target.lower():
        return Match("SEN-L011", "high", "Template for administrator rights was changed", "The change spreads to every administrator account.",
                     ("T1098", "Account Manipulation"), observed)
    return None


def _account_change(e: LogEvent) -> Optional[Match]:
    f = e.fields
    who = {"username": f.get("SubjectUserName")}
    if e.event_id == "4781":
        old, new = str(f.get("OldTargetUserName") or ""), str(f.get("NewTargetUserName") or "")
        if old.endswith("$") == new.endswith("$"):
            return None
        return Match("SEN-L024", "critical", f"Computer account {old} renamed to {new}", "This is used to pose as a domain controller (noPac).",
                     ("T1068", "Exploitation for Privilege Escalation"), {**who, "old_name": old, "new_name": new})
    if e.event_id == "4765":
        return Match("SEN-L011", "high", f"{f.get('TargetUserName')} received the rights of {f.get('SourceUserName')}",
                     "The SID history gives an account the rights of another one. Outside a domain migration this is an attack.",
                     ("T1134.005", "SID-History Injection"), {**who, "account": f.get("TargetUserName"), "source_sid": f.get("SourceSid")})
    if e.event_id == "4794":
        return Match("SEN-L011", "high", "Recovery password of a domain controller was changed", "It opens the domain controller without a domain account.",
                     ("T1098", "Account Manipulation"), who)
    user = str(f.get("SubjectUserName") or "")  # 4741: a computer account was created
    if user.endswith("$") or user.upper() in ("", "ANONYMOUS LOGON", "SYSTEM"):
        return None
    return Match("SEN-L010", "medium", f"Computer account created: {f.get('TargetUserName')}",
                 f"{user} added a computer to the domain. Attackers use such accounts to gain rights.", ("T1136.002", "Domain Account"),
                 {**who, "account": f.get("TargetUserName")})


def _group_listed(e: LogEvent) -> Optional[Match]:
    program, sid = name_of(str(e.fields.get("CallerProcessName") or "")), str(e.fields.get("TargetSid") or "")
    if sid == "S-1-5-32-544" and program in ("", "-") and number(e.fields.get("CallerProcessId") or 1) == 0 and not str(e.fields.get("SubjectUserName") or "$").endswith("$"):
        return Match("SEN-L007", "medium", f"{e.fields.get('SubjectUserName')} listed the administrators from another computer",
                     "Tools that map a network ask many computers for this list.", ("T1069.001", "Local Groups"), {"username": e.fields.get("SubjectUserName")})
    if sid != "S-1-5-32-544" or program not in ("net.exe", "net1.exe", "powershell.exe", "pwsh.exe", "wmic.exe", "cmd.exe"):
        return None
    return Match("SEN-L007", "low", f"{e.fields.get('SubjectUserName')} listed the administrators", f"It was done with {program}.",
                 ("T1069.001", "Local Groups"), {"username": e.fields.get("SubjectUserName"), "program": program})


def _object_access(e: LogEvent) -> Optional[Match]:
    program = str(e.fields.get("ProcessName") or "")
    if not str(e.fields.get("ObjectName") or "").lower().endswith("\\lsass.exe") or _trusted(program):
        return None
    if not number(e.fields.get("AccessMask") or 0) & 0x10:
        return None
    return Match("SEN-L016", "high", f"{name_of(program) or 'A program'} read the memory of lsass.exe",
                 "lsass.exe keeps the passwords and keys of everyone who is logged in.", _LSASS, {"program": program})


_REMOTE_CONTROL = {"svcctl": "services", "atsvc": "scheduled tasks"}


def _share_access(e: LogEvent) -> Optional[Match]:
    share, target = str(e.fields.get("ShareName") or "").upper(), str(e.fields.get("RelativeTargetName") or "")
    observed = {"source_ip": e.ip or None, "share": share, "file": target}
    if share.endswith(("\\ADMIN$", "\\C$")) and re.search(_PROGRAM_FILE + "$", target, _I):
        if number(e.fields.get("AccessMask") or 0) & 0x2:
            return Match("SEN-L021", "high", f"{name_of(target)} copied to this computer over {share[3:].strip(chr(92))}",
                         "A program was written through an administrator share.", ("T1570", "Lateral Tool Transfer"), observed)
    if re.search(r"(?:^|\\)(?:ntds\.dit|config\\(?:sam|security)|login data|ntuser\.dat|\w*lsass\w*\.dmp)$|\\microsoft\\(?:protect|credentials)\\.", target, _I) \
            and e.ip not in ("", "127.0.0.1", "::1"):
        return Match("SEN-L016", "high", f"Stored passwords were read from another computer ({name_of(target)})", f"{e.ip} opened the file over the network.",
                     ("T1555", "Credentials from Password Stores"), observed)
    if share.endswith("\\SYSVOL") and number(e.fields.get("AccessMask") or 0) & 0x2 and re.search(r"\\(?:scheduledtasks\.xml|gpttmpl\.inf|scripts\.ini|[^\\]+\.(?:exe|bat|ps1|vbs|msi))$", target, _I):
        return Match("SEN-L020", "medium", f"Group policy file changed: {name_of(target)}", "Every computer that the policy applies to will run or use it.",
                     ("T1484.001", "Group Policy Modification"), observed)
    if share.endswith("\\IPC$"):
        if match := next((p for p in _PIPES if p[0].search("\\" + target)), None):
            return Match(match[1], match[2], match[3], f"The named pipe {target} was used over the network.", match[4], observed)
        if (what := _REMOTE_CONTROL.get(target.lower())) and e.ip not in ("", "127.0.0.1", "::1"):
            return Match("SEN-L021", "medium", f"{e.ip} controlled the {what} of this computer", "Administrators do this, and so do attackers who spread.",
                         ("T1021.002", "SMB/Windows Admin Shares"), observed)
    return None


def _logon(e: LogEvent) -> Optional[Match]:
    f = e.fields
    kind, local = str(f.get("LogonType") or ""), e.ip.startswith("127.") or e.ip == "::1"
    if kind == "10" and local:
        return _tunnel(e, e.ip)
    if kind == "9" and str(f.get("LogonProcessName") or "").strip().lower() == "seclogo":
        return Match("SEN-L022", "medium", "Login with someone else's credentials",
                     "New credentials were used only for network access. Pass-the-hash tools do this, and so does runas /netonly.",
                     ("T1550.002", "Pass the Hash"), {"username": f.get("TargetOutboundUserName") or e.user or None})
    if kind == "3" and local and number(f.get("IpPort") or 0) and str(f.get("TargetUserSid") or "").endswith("-500") \
            and str(f.get("AuthenticationPackageName") or "").lower() == "kerberos":
        return Match("SEN-L024", "high", f"{e.user or 'The administrator'} logged in from this computer itself over the network",
                     "Tools that relay Kerberos tickets become administrator this way.", ("T1558", "Steal or Forge Kerberos Tickets"),
                     {"username": e.user or None, "address": e.ip})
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
    service, weak = str(f.get("ServiceName") or ""), number(f.get("TicketEncryptionType") or 0) in (0x17, 0x18)
    if not weak or number(f.get("Status") or 0):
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


# --------------------------------------------------------------------------- #
# Other logs
# --------------------------------------------------------------------------- #
def _malware(e: LogEvent) -> Optional[Match]:
    threat = str(e.fields.get("Threat Name") or "malware")
    severe = str(e.fields.get("Severity Name") or "").lower() in ("severe", "high")
    return Match("SEN-L018", "high" if severe else "medium", f"Microsoft Defender found {threat}",
                 f"It was found in {str(e.fields.get('Path') or 'an unknown place')[:300]}.", None,
                 {"threat": threat, "file": str(e.fields.get("Path") or "")[:500], "username": e.fields.get("Detection User")})


def _defender_setting(e: LogEvent) -> Optional[Match]:
    value = str(e.fields.get("New Value") or "")
    if not re.search(r"\\Exclusions\\|\\Disable\w+ = 0x1\b", value, _I):
        return None
    return Match("SEN-L009", "high", "Microsoft Defender was told to look away", f"New setting: {value[:200]}", None, {"setting": value[:300]})


def _database_copied(e: LogEvent) -> Optional[Match]:
    path = next((str(v) for v in e.fields.values() if str(v).lower().endswith("ntds.dit")), "")
    if not path or re.match(r"^[a-z]:\\windows\\ntds\\", path, _I):
        return None
    return Match("SEN-L016", "critical", "Copy of the domain password database", f"The database was opened at {path}.", _NTDS, {"file": path})


def _exit_monitor(e: LogEvent) -> Optional[Match]:
    values = [str(v) for v in e.fields.values()]
    if not any(v.lower().endswith("\\lsass.exe") for v in values):
        return None
    return Match("SEN-L016", "high", "lsass.exe was made to write its memory to disk", "Silent process exit is misused to copy stored passwords.",
                 _LSASS, {"details": "; ".join(values)[:300]})


def _sql_command(e: LogEvent) -> Optional[Match]:
    if "xp_cmdshell" not in e.text.lower():
        return None
    if e.event_id == "15281":
        return Match("SEN-L007", "medium", "Blocked attempt to run commands through SQL Server", "Someone tried xp_cmdshell, which is switched off.",
                     ("T1505.001", "SQL Stored Procedures"), {"details": e.text.strip()[:300]})
    return Match("SEN-L009", "high", "SQL Server was allowed to run commands", "xp_cmdshell was changed.", ("T1505.001", "SQL Stored Procedures"),
                 {"details": e.text.strip()[:300]})


_FILE_HOSTS = re.compile(TUNNELS_AND_HOSTS, _I)
_KNOWN_DOWNLOADS = re.compile(
    r"^https?://(?:[\w-]+\.)*(?:microsoft\.com|windowsupdate\.com|windows\.net|msedge\.net|office\.(?:com|net)|sfx\.ms|live\.com|google\.com|googleapis\.com"
    r"|gvt1\.com|mozilla\.(?:org|net)|adobe\.com|visualstudio\.com|azureedge\.net|akamaized\.net|dropbox\.com|hp\.com|dell\.com|lenovo\.com)[/:]", _I)


def _background_download(e: LogEvent) -> Optional[Match]:
    url = str(e.fields.get("url") or "")
    technique = ("T1197", "BITS Jobs")
    observed = {"url": url[:500], "job": e.fields.get("name")}
    if re.match(r"^(?:file:/+)?[a-z]:\\.*\.(?:exe|dll|bat|ps1)$", url, _I):
        return Match("SEN-L020", "high", f"Background transfer copies {name_of(url)}", "Attackers use such jobs to start programs again and again.",
                     technique, observed)
    if _KNOWN_DOWNLOADS.match(url):
        return None
    if _FILE_HOSTS.search(url.split("/")[2] if url.count("/") > 1 else ""):
        return Match("SEN-L026", "high", f"Background download from {url.split('/')[2]}", "Anyone can put files on this site without a name.", technique, observed)
    if re.match(r"^https?://\d{1,3}(?:\.\d{1,3}){3}[:/]", url, _I) or re.search(r"\.(?:exe|dll|ps1|bat|vbs|hta|scr|7z|rar)(?:$|\?)", url, _I):
        return Match("SEN-L026", "medium", f"Background download from {url.split('/')[2] if url.count('/') > 1 else url}",
                     "The Windows transfer service fetched a file from an unusual place.", technique, observed)
    return None


def _remote_shell(e: LogEvent) -> Match:
    return Match("SEN-L021", "medium", "Remote PowerShell session opened on this computer", "Confirm that an administrator did this.",
                 ("T1021.006", "Windows Remote Management"), {"username": e.fields.get("username") or e.user or None})


def _dns_plugin(e: LogEvent) -> Match:
    return Match("SEN-L025", "high", "DNS server loaded an extra library", "Attackers use this to run code on a domain controller.",
                 ("T1574.001", "DLL"), {"details": e.text.strip()[:300]})


_PLAIN_JOIN = re.compile(r"""['"]\s*\+\s*['"]""")
_TICKS = re.compile(r"\w`\w")
_CHAR_CODES = re.compile(r"\[char\]\s*\(?\s*(?:0x)?\d", _I)
_FORMATTED = re.compile(r"""\{\d+\}\{\d+\}[^\n]{0,400}["']\s*-f\s*['"]""", _I)


def hidden_powershell(text: str) -> bool:
    """Tell whether a script is written so that people and scanners cannot read it."""
    joins, ticks = len(_PLAIN_JOIN.findall(text)), len(_TICKS.findall(text))
    return joins >= 12 or (joins >= 4 and ticks >= 4) or ticks >= 15 or len(_CHAR_CODES.findall(text)) >= 8 or len(_FORMATTED.findall(text)) >= 3


# (what must all appear in the script, severity, title, technique)
_SCRIPT_TRICKS = tuple(
    (tuple(re.compile(part, _I) for part in parts), severity, title, technique)
    for parts, severity, title, technique in (
        ((r"amsiutils|amsiinitfailed|amsiscanbuffer",), "high", "PowerShell turned off virus scanning of scripts",
         ("T1562.001", "Disable or Modify Tools")),
        ((r"\bminidumpwritedump\b|\bout-minidump\b",), "high", "PowerShell copied a program's memory", _LSASS),
        ((r"\bvirtualalloc", r"\b(?:createthread|createremotethread|writeprocessmemory|getdelegateforfunctionpointer)"),
         "high", "PowerShell ran machine code in memory", ("T1055", "Process Injection")),
        ((r"frombase64string", r"gzipstream|deflatestream", r"\biex\b|invoke-expression|scriptblock\]?::create"),
         "high", "PowerShell ran packed code", ("T1027", "Obfuscated Files or Information")),
        ((r"\.downloadfile\s*\(", r"start-process|invoke-item|\bii\b|\[diagnostics\.process\]|\.create\("),
         "high", "PowerShell downloaded and started a program", ("T1105", "Ingress Tool Transfer")),
        ((r"promptforcredential\(",), "medium", "PowerShell asked the user for a password", ("T1056.002", "GUI Input Capture")),
    )
)


def _script(e: LogEvent) -> Optional[Match]:
    text = str(e.fields.get("ScriptBlockText") or e.fields.get("Data1") or "")
    if "# Copyright (c) Microsoft" in text or "SIG # Begin signature block" in text:
        return None
    observed = {"command": text.strip()[:500], "username": e.user or None}
    for parts, severity, title, technique in _SCRIPT_TRICKS:
        if all(part.search(text) for part in parts):
            return Match("SEN-L007", severity, title, "The script uses a method common in attacks.", technique, observed)
    if hidden_powershell(text):
        return Match("SEN-L007", "high", "PowerShell code that hides what it does", "The text is split and scrambled so that it cannot be read.",
                     ("T1027", "Obfuscated Files or Information"), observed)
    return None


def _program_started(e: LogEvent) -> Optional[Match]:
    return stronger(process_started(e), match_command_line(e))


# event ID -> (part of the log's name, check)
_CHECKS: dict[str, tuple[tuple[str, Callable[[Any], Optional[Match]]], ...]] = {
    "1": (("sysmon", _program_started),),
    "3": (("sysmon", _connection),),
    "6": (("sysmon", _driver_loaded),),
    "7": (("sysmon", _library_loaded),),
    "8": (("sysmon", _remote_thread),),
    "10": (("sysmon", _process_opened),),
    "11": (("sysmon", _file_created),),
    "15": (("sysmon", _file_created),),
    "13": (("sysmon", _registry_set),),
    "17": (("sysmon", _pipe),),
    "18": (("sysmon", _pipe),),
    "19": (("sysmon", _wmi_subscription),),
    "20": (("sysmon", _wmi_subscription),),
    "21": (("sysmon", _wmi_subscription),),
    "25": (("sysmon", _tampering),),
    "5861": (("wmi-activity", _wmi_subscription),),
    "4688": (("security", _program_started),),
    "4657": (("security", _registry_edited),),
    "4662": (("security", _directory_access),),
    "5136": (("security", _directory_change),),
    "4741": (("security", _account_change),),
    "4765": (("security", _account_change),),
    "4781": (("security", _account_change),),
    "4794": (("security", _account_change),),
    "4799": (("security", _group_listed),),
    "4656": (("security", _object_access),),
    "4663": (("security", _object_access),),
    "5145": (("security", _share_access),),
    "4624": (("security", _logon),),
    "4768": (("security", _ticket),),
    "4769": (("security", _ticket),),
    "1116": (("defender", _malware),),
    "5007": (("defender", _defender_setting),),
    "1149": (("terminalservices", _rdp_login),),
    "4104": (("powershell", _script),),
    "800": (("powershell", _script),),
    "59": (("bits-client", _background_download),),
    "91": (("winrm", _remote_shell),),
    "169": (("winrm", _remote_shell),),
    "770": (("dns", _dns_plugin),),
    "216": (("application", _database_copied),),
    "325": (("application", _database_copied),),
    "326": (("application", _database_copied),),
    "327": (("application", _database_copied),),
    "3001": (("application", _exit_monitor),),
    "15281": (("application", _sql_command),),
    "15457": (("application", _sql_command),),
}


def _any_of(*parts: Union[str, re.Pattern]) -> re.Pattern:
    return re.compile("|".join(f"(?:{p if isinstance(p, str) else p.pattern})" for p in parts), _I)


# What the busiest events need at least for their check to match: (fields, pattern) pairs, any line of them
_NEEDED: dict[str, tuple[tuple[tuple[str, re.Pattern], ...], ...]] = {
    "3": ((("Image", _any_of(*(re.escape(name) + r"\W*$" for name in sorted(_QUIET_ONLINE)))),), (("DestinationPort", re.compile(r"\D|^0|^(?:88|135|445|3389|5985|5986)$")),)),
    "6": ((("Signed", re.compile(r"^false$", _I)),), (("ImageLoaded", ODD_FOLDER),)),
    "7": ((("Signed", re.compile(r"^false$", _I)),), (("ImageLoaded", re.compile(r"^(?:\\\\|[a-z]:\\windows \\)", _I)),)),
    "10": ((("TargetImage", re.compile(r"lsass\.exe", _I)),), (("CallTrace", re.compile(r"UNKNOWN\(")),)),
    "11": ((("TargetFilename", _any_of(*(p for p, *_rest in _FILES), r"\.(?:aspx?|ashx|asmx|php\d?|jspx?|exe|dll|sys|bat|cmd|vbs|vbe|js|jse|ps1|hta|scr)$")),),),
    "13": ((("TargetObject", _any_of(*(p for p, *_rest in _REGISTRY))),),),
    "17": ((("PipeName", _any_of(*(p for p, *_rest in _PIPES))),),),
    "4624": ((("@address", _ANY),), (("LogonType", re.compile(r"^9$")),)),
    "4656": ((("ObjectName", re.compile(r"\\lsass\.exe$", _I)),),),
    "4662": ((("Properties", _REPLICATION),),),
    "4768": ((("TicketEncryptionType", re.compile(r"^\s*(?:0x0*1[78]|2[34])\s*$", _I)),),),
    "4799": ((("TargetSid", re.compile(r"^S-1-5-32-544$")),),),
}
_NEEDED.update({"15": _NEEDED["11"], "18": _NEEDED["17"], "4663": _NEEDED["4656"], "4769": _NEEDED["4768"]})


def screens() -> Iterator[tuple[str, str, list[tuple[list[str], re.Pattern]]]]:
    """Yield ``(event ID, part of the log's name, [(fields, pattern), ...])``: only events that fit one of these can match."""
    for number, checks in _CHECKS.items():
        for log_name, _check in checks:
            for line in _NEEDED.get(number, ((),)):
                yield number, log_name, [([name], pattern) for name, pattern in line]
    yield from table_screens()
    for number in ("4625", "4771"):
        yield number, "", [(["@address"], _ANY)]


def match_windows(event: LogEvent) -> Optional[Match]:
    """Return what a Windows event shows, or None."""
    for log_name, check in _CHECKS.get(event.event_id, ()):
        if log_name in event.source.lower() and (match := check(event)):
            return match
    return match_table(event)


# Groups whose members control a computer or the domain, by the end of their SID
_PRIVILEGED = re.compile(r"-(?:512|518|519|520|544|548|549|550|551)$")


def event_severity(event: LogEvent, severity: str) -> str:
    """Adjust the severity of a fixed event ID by what it is about."""
    f = event.fields
    if event.event_id in ("4728", "4732", "4756"):
        sid = str(f.get("TargetSid") or "")
        return severity if not sid or _PRIVILEGED.search(sid) else "low"
    if event.event_id == "4720":
        name = str(f.get("TargetUserName") or "")
        return "high" if name.endswith("$") and name.lower() != "homegroupuser$" else severity
    if event.event_id == "4698":
        return "high" if _ODD_PROGRAM.search(str(f.get("TaskContent") or "")) else severity
    if event.event_id in ("7045", "4697"):
        path = str(f.get("ImagePath") or f.get("ServiceFileName") or "")
        program = re.match(r'\s*(?:"[^"]*"|.*?\.exe\b|.*)', path, _I)[0]  # an option may name any folder
        if ODD_FOLDER.search(program) or _RUNS_CODE.search(path) or re.search(r"%comspec%|\\\\127\.0\.0\.1\\|admin\$", path, _I):
            return "high"
        return "low" if re.search(r"system32\\(?:drivers|driverstore)\\|\\svchost\.exe\b|\\windows defender\\|\.sys$", path, _I) else severity
    return severity
