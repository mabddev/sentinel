"""Rules for programs that start other programs (Sysmon 1 and Security 4688)."""

from __future__ import annotations

import re
from typing import TYPE_CHECKING, Any, Optional

from sentinel.modules.detection.windows_common import ODD_FOLDER, Match, name_of

if TYPE_CHECKING:
    from sentinel.modules.detection.log_rules import LogEvent

_CONSOLES = {"cmd.exe", "powershell.exe", "pwsh.exe"}
_SCRIPTS = {"wscript.exe", "cscript.exe", "mshta.exe"}
_SHELLS = {*_CONSOLES, *_SCRIPTS, "rundll32.exe", "regsvr32.exe", "bitsadmin.exe", "certutil.exe"}
_OFFICE = {"winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe", "mspub.exe", "visio.exe", "msaccess.exe", "eqnedt32.exe"}
SERVERS = {
    "w3wp.exe", "httpd.exe", "nginx.exe", "php-cgi.exe", "sqlservr.exe", "mysqld.exe", "umworkerprocess.exe",
    *(f"tomcat{n}.exe" for n in ("", 7, 8, 9, 10)),
}
_BROWSERS = {"iexplore.exe", "chrome.exe", "msedge.exe", "firefox.exe"}
_LOGON_TOOLS = {"utilman.exe", "sethc.exe", "osk.exe", "magnify.exe", "narrator.exe", "displayswitch.exe", "atbroker.exe"}
# Windows raises the rights of these without asking, so attackers make them start their own program.
_AUTO_ELEVATED = {
    "consent.exe", "fodhelper.exe", "computerdefaults.exe", "sdclt.exe", "changepk.exe", "eventvwr.exe", "wsreset.exe", "slui.exe",
    "cmstp.exe", "compmgmtlauncher.exe", "msconfig.exe", "dccw.exe", "cleanmgr.exe", "taskhostw.exe",
}
_CRASH_HELPERS = {"werfault.exe", "wermgr.exe", "conhost.exe", "dwwin.exe", "drwtsn32.exe"}

# (starting programs, started programs, severity, explanation, technique)
_PARENTS = (
    (_OFFICE, _SHELLS, "high", "Office documents should not start command tools.", ("T1566.001", "Spearphishing Attachment")),
    (SERVERS, _SHELLS, "high", "A server program should not open a command tool.", ("T1190", "Exploit Public-Facing Application")),
    (_BROWSERS, {*_SCRIPTS, "powershell.exe", "pwsh.exe"}, "high", "A downloaded script was opened from the browser.",
     ("T1204.002", "Malicious File")),
    ({"mshta.exe", "hh.exe", "wscript.exe", "cscript.exe"}, {*_CONSOLES, "mshta.exe", "rundll32.exe", "regsvr32.exe"}, "high",
     "A script or help file opened a command tool.", ("T1204.002", "Malicious File")),
    ({"winlogon.exe"}, _CONSOLES, "high", "A command window was opened from the logon screen.", ("T1546.008", "Accessibility Features")),
    (_AUTO_ELEVATED, _SHELLS, "high", "Windows gives this program extra rights without asking, and it passed them on.",
     ("T1548.002", "Bypass User Account Control")),
    ({"services.exe"}, _CONSOLES, "high", "A Windows service was set up to run a command.", ("T1569.002", "Service Execution")),
    ({"wmiprvse.exe"}, _SHELLS, "medium", "WMI started a command, possibly from another computer.",
     ("T1047", "Windows Management Instrumentation")),
    ({"wsmprovhost.exe", "winrshost.exe"}, _SHELLS, "medium", "The command came from another computer through remote PowerShell.",
     ("T1021.006", "Windows Remote Management")),
)

# These rarely start anything; what they normally do start is listed.
_QUIET_PROGRAMS = {
    "spoolsv.exe": {"splwow64.exe", "printisolationhost.exe", "regsvr32.exe", "rundll32.exe", "spoolsv.exe"},
    "lsass.exe": {"lsass.exe", "efsui.exe", "lsaiso.exe"},
    "conhost.exe": set(),
}

# Original name -> other normal names
_RENAMED: dict[str, tuple[str, ...]] = {
    "cmd.exe": (), "powershell.exe": (), "pwsh.dll": ("pwsh.exe",), "rundll32.exe": (), "regsvr32.exe": (), "mshta.exe": (),
    "certutil.exe": (), "wmic.exe": (), "cscript.exe": (), "wscript.exe": (), "psexec.exe": ("psexec64.exe",), "msbuild.exe": (),
    "psexesvc.exe": (), "procdump": ("procdump.exe", "procdump64.exe", "procdump64a.exe"), "installutil.exe": (), "schtasks.exe": (),
}

# COM objects that run a program with administrator rights
_ELEVATED_COM = re.compile(
    r"3E5FC7F9-9A51-4367-9063-A120244FBEC7|D2E7041B-2927-42FB-8E9F-7CE93B6DC937|4D111E08-CBF7-4F12-A926-2C7920AF52FC"
    r"|E9495B87-D950-4AB5-87A5-FF6D70BF3E90", re.IGNORECASE)
_SYSTEM_USER = re.compile(r"\\(?:SYSTEM|SYSTÈME)$", re.IGNORECASE)
_LOOKING_AROUND = {"whoami.exe", "net.exe", "net1.exe", "ipconfig.exe", "systeminfo.exe", "nltest.exe", "hostname.exe", "quser.exe"}


def process_started(e: LogEvent) -> Optional[Match]:
    f = e.fields
    image = str(f.get("Image") or f.get("NewProcessName") or "")
    parent = str(f.get("ParentImage") or f.get("ParentProcessName") or "")
    child, starter = name_of(image), name_of(parent)
    parent_command = str(f.get("ParentCommandLine") or "")
    as_system = bool(_SYSTEM_USER.search(str(f.get("User") or "")))
    observed: dict[str, Any] = {"program": image, "started_by": parent, "command": str(f.get("CommandLine") or "")[:500]}

    original = str(f.get("OriginalFileName") or "").lower().removesuffix(".mui")
    original = {"psexec.c": "psexec.exe"}.get(original, original)
    if original in _RENAMED and child and child not in (original, *_RENAMED[original]):
        return Match("SEN-L023", "high", f"{original} renamed to {child}", "A system tool runs under another name.", None, observed)

    title = f"{starter} started {child}"
    for starters, started, severity, explanation, technique in _PARENTS:
        if starter in starters and child in started:
            rule_id = "SEN-L024" if technique[0].startswith("T1548") else "SEN-L019"
            return Match(rule_id, severity, title, explanation, technique, observed)

    if starter in _LOGON_TOOLS and child not in _LOGON_TOOLS | _CRASH_HELPERS and (as_system or child in _CONSOLES):
        return Match("SEN-L019", "high", title, "A tool of the logon screen was used to start another program.",
                     ("T1546.008", "Accessibility Features"), observed)
    if starter in _QUIET_PROGRAMS and child not in _QUIET_PROGRAMS[starter] | _CRASH_HELPERS:
        return Match("SEN-L017", "high", title, "This part of Windows does not start such programs, so other code may run inside it.",
                     None, observed)
    if starter == "dllhost.exe" and _ELEVATED_COM.search(parent_command) and child not in _CRASH_HELPERS:
        return Match("SEN-L024", "high", title, "A hidden Windows component was used to start a program with administrator rights.",
                     ("T1548.002", "Bypass User Account Control"), observed)
    if starter == "mmc.exe" and child in _SHELLS:
        if "-embedding" in parent_command.lower():
            return Match("SEN-L019", "high", title, "A command was started from another computer through DCOM.",
                         ("T1021.003", "Distributed Component Object Model"), observed)
        return Match("SEN-L024", "medium", title, "A management window opened a command tool with its own rights.",
                     ("T1548.002", "Bypass User Account Control"), observed)
    if starter == "svchost.exe" and "dcomlaunch" in parent_command.lower() and child in _CONSOLES | _SCRIPTS:
        return Match("SEN-L019", "high", title, "A command was started through DCOM or by code inside a Windows service.",
                     ("T1021.003", "Distributed Component Object Model"), observed)

    if as_system and ODD_FOLDER.search(parent) and child in _SHELLS | _LOOKING_AROUND:
        return Match("SEN-L024", "critical", f"{starter} got SYSTEM rights", f"It started {child} as SYSTEM, the most powerful account.",
                     ("T1068", "Exploitation for Privilege Escalation"), observed)
    if as_system and child == "whoami.exe":
        return Match("SEN-L024", "high", "Someone checked for SYSTEM rights", "whoami ran as SYSTEM, which attackers do after raising their rights.",
                     ("T1033", "System Owner/User Discovery"), observed)
    if starter in ("powershell.exe", "pwsh.exe") and re.search(r"\\temp\\|\\users\\public\\", image, re.IGNORECASE):
        return Match("SEN-L019", "medium", f"PowerShell started {child} from a temporary folder", "Downloaders save and start malware this way.",
                     ("T1204.002", "Malicious File"), observed)
    return None
