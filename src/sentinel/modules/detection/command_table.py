"""Command lines that Windows programs are started with and what they are used for in attacks.

Severity follows how often administrators and setup programs run the same command.
"""

from __future__ import annotations

import re
from typing import TYPE_CHECKING, Optional

from sentinel.modules.detection.windows_common import ODD_FOLDER, Match, name_of

if TYPE_CHECKING:
    from sentinel.modules.detection.log_rules import LogEvent

_ODD = ODD_FOLDER.pattern
_EXE = r"(?:\.exe)?\"?\s"
COMMAND_FIELDS = ("CommandLine", "ProcessCommandLine")

# (pattern, rule, severity, title, technique)
_TABLE = (
    # --- Passwords ---------------------------------------------------------- #
    (r"\\globalroot\\device\\harddiskvolumeshadowcopy\d*\\", "SEN-L016", "high", "File copied out of a shadow copy", ("T1003.003", "NTDS")),
    (rf"\besentutl{_EXE}.*/(?:vss|y\b.*\\(?:ntds\.dit|config\\sam|login data))|\bdiskshadow{_EXE}.*[/-]s\b", "SEN-L016", "high",
     "Locked file copied with a shadow copy", ("T1003.003", "NTDS")),
    (rf"\bvssadmin{_EXE}.*\bcreate\s+shadow|\bshadowcopy\s+call\s+create\b", "SEN-L016", "medium", "Shadow copy created", ("T1003.003", "NTDS")),
    (rf"\bnetsh{_EXE}.*\bwlan\b.*\bkey\s*=\s*clear\b", "SEN-L016", "high", "Wi-Fi passwords were shown", ("T1555", "Credentials from Password Stores")),
    (rf"\bcmdkey{_EXE}.*/list\b|\bvaultcmd{_EXE}.*/list|keymgr\.dll\"?,\s*krshowkeymgr", "SEN-L016", "medium", "Saved logins were listed",
     ("T1555.004", "Windows Credential Manager")),
    (rf"\bfindstr{_EXE}.*\bc?password\b|\breg{_EXE}\s*query\b.*(?:/f\s+\"?password|\\winlogon\b|\\putty\\sessions|\\winvnc|\\realvnc)", "SEN-L016", "medium",
     "Searched for passwords", ("T1552", "Unsecured Credentials")),
    (rf"\bsetspn{_EXE}.*-q\s+\S*\*", "SEN-L016", "medium", "Searched for service accounts to attack", ("T1558.003", "Kerberoasting")),
    # --- Looking around ----------------------------------------------------- #
    (rf"\bnltest{_EXE}.*/(?:domain_trusts|dclist|all_trusts)|\bdsquery{_EXE}|\badfind{_EXE}|\bldifde{_EXE}.*-f\b", "SEN-L007", "medium",
     "The domain was explored", ("T1482", "Domain Trust Discovery")),
    (rf"\bnet1?{_EXE}\s*(?:group|localgroup)\s+\"?(?:domain admins|enterprise admins|exchange trusted subsystem|domain controllers|administrators)\"?(?!.*/(?:add|del))",
     "SEN-L007", "medium", "Administrators were listed", ("T1069", "Permission Groups Discovery")),
    (rf"\bnet1?{_EXE}\s*(?:user|group|accounts|view)\b.*/do(?:main)?\b|\bnet1?{_EXE}\s*view\b", "SEN-L007", "low", "Users or computers were listed",
     ("T1087.002", "Domain Account")),
    (rf"\bwhoami{_EXE}.*/(?:priv|all|groups)\b", "SEN-L007", "low", "Someone checked their own rights", ("T1033", "System Owner/User Discovery")),
    # --- Other computers ---------------------------------------------------- #
    (rf"\bsc{_EXE}\s*\\\\\S+\s+(?:create|config|start)\b", "SEN-L021", "high", "Service set up on another computer", ("T1021.002", "SMB/Windows Admin Shares")),
    (rf"\bschtasks{_EXE}.*/s\s+(?!localhost)\S+.*/(?:create|run|tn)\b|\bschtasks{_EXE}.*/create\b.*\s/s\s", "SEN-L021", "medium",
     "Scheduled task set up on another computer", ("T1053.005", "Scheduled Task")),
    (rf"\bwmic{_EXE}.*/node:|\bwinrs{_EXE}.*[/-]r(?:emote)?:|\bpsexec(?:64)?{_EXE}.*\\\\\S+", "SEN-L021", "medium", "Command run on another computer",
     ("T1021", "Remote Services")),
    (rf"\btscon{_EXE}.*/dest:|\bmstsc{_EXE}.*/shadow:", "SEN-L022", "high", "Took over or watched a Remote Desktop session", ("T1563.002", "RDP Hijacking")),
    (rf"\bnet1?{_EXE}\s*use\b.*\\\\\S+\\(?:admin|[a-z]|ipc)\$", "SEN-L021", "low", "Administrator share of another computer opened",
     ("T1021.002", "SMB/Windows Admin Shares")),
    # --- Staying on the computer -------------------------------------------- #
    (rf"\bschtasks{_EXE}.*/create\b.*/tr\s.*(?:{_ODD}|\bpowershell|\bcmd\b|\bmshta|\bwscript|\brundll32|\bregsvr32|https?://)", "SEN-L012", "high",
     "Scheduled task runs an unusual program", ("T1053.005", "Scheduled Task")),
    (rf"\bschtasks{_EXE}.*/create\b.*/ru\s+\"?(?:nt authority\\)?system", "SEN-L012", "medium", "Scheduled task with SYSTEM rights created",
     ("T1053.005", "Scheduled Task")),
    (rf"\bsc{_EXE}\s*(?:create|config)\b.*\bbinpath\s*=.*(?:{_ODD}|\bpowershell|\bcmd\b|%comspec%|\brundll32)", "SEN-L012", "high",
     "Service set to run an unusual program", ("T1543.003", "Windows Service")),
    (rf"\bsc{_EXE}\s*(?:sdset\b|failure\b.*\bcommand\s*=)", "SEN-L012", "medium", "Rights or recovery of a service were changed", ("T1543.003", "Windows Service")),
    (rf"\breg{_EXE}\s*add\b.*\\(?:currentversion\\run(?:once)?|image file execution options|silentprocessexit|winlogon|appinit_dlls)\b", "SEN-L020", "medium",
     "Autostart entry added from a command line", ("T1547.001", "Registry Run Keys / Startup Folder")),
    (rf"\bbitsadmin{_EXE}.*/setnotifycmdline\b", "SEN-L020", "high", "Background transfer set to start a program", ("T1197", "BITS Jobs")),
    (rf"\bnetsh{_EXE}.*\badd\s+helper\b", "SEN-L020", "high", "Library added to netsh", ("T1546.007", "Netsh Helper DLL")),
    (rf"\bmofcomp{_EXE}.*(?:{_ODD})", "SEN-L020", "medium", "WMI changed with a file from an unusual folder",
     ("T1546.003", "Windows Management Instrumentation Event Subscription")),
    # --- Rights ------------------------------------------------------------- #
    (r"\becho\s+\S+\s*>\s*\\\\\.\\pipe\\", "SEN-L024", "high", "Trick to take over SYSTEM rights", ("T1134.001", "Token Impersonation/Theft")),
    (rf"\brunas{_EXE}.*/savecred", "SEN-L024", "medium", "Program started with a saved login", ("T1078", "Valid Accounts")),
    (rf"\bicacls{_EXE}.*/grant\b.*\b(?:everyone|\*s-1-1-0)\b.*\bf\b", "SEN-L009", "medium", "Everyone was given full access to files",
     ("T1222.001", "Windows File and Directory Permissions Modification")),
    # --- Hiding and switching off protection -------------------------------- #
    (rf"\b(?:sc|net1?){_EXE}\s*(?:stop|delete|config)\s+\"?(?:windefend|sense|wdfilter|mpssvc|eventlog|sysmon\w*|wscsvc)\b", "SEN-L009", "high",
     "Protection or logging was stopped", ("T1562.001", "Disable or Modify Tools")),
    (rf"\bfltmc{_EXE}.*\bunload\b|\bwevtutil{_EXE}\s*(?:sl|set-log)\b.*/e:false|\blogman{_EXE}.*\bstop\b.*\beventlog", "SEN-L009", "high",
     "Logging was switched off", ("T1562.002", "Disable Windows Event Logging")),
    (r"\badd-mppreference\b.*-exclusion", "SEN-L009", "high", "Microsoft Defender was told to ignore something", ("T1562.001", "Disable or Modify Tools")),
    (rf"\bfsutil{_EXE}.*\busn\s+deletejournal\b|\bshadowcopy\s+delete\b|win32_shadowcopy.*\bdelete\b|\bvssadmin{_EXE}.*\bresize\s+shadowstorage\b", "SEN-L008", "high",
     "Traces or backups were deleted", ("T1490", "Inhibit System Recovery")),
    (rf"\battrib{_EXE}.*\+[sh]\b.*(?:{_ODD}|\.(?:exe|dll|bat|ps1|vbs|jspx?|aspx?)\b)", "SEN-L008", "medium", "A program file was hidden", ("T1564.001", "Hidden Files and Directories")),
    (r"\bping\b[^&]{0,60}&+\s*(?:del|erase|rmdir)\b|\bcmd\b.*\b(?:timeout|choice)\b[^&]{0,60}&+\s*(?:del|erase)\b", "SEN-L008", "medium",
     "A program deleted its own file", ("T1070.004", "File Deletion")),
    (r"(?:\^[a-z0-9]){6}|(?:\w\^\w*){10}|(?:%\w+:~-?\d+(?:,-?\d+)?%.*){4}", "SEN-L007", "high", "Command that hides what it does", ("T1027", "Obfuscated Files or Information")),
    (r"^\"?[a-z]:\\windows \\", "SEN-L024", "high", "Program in a fake Windows folder", ("T1036.005", "Match Legitimate Resource Name or Location")),
    # --- Trusted programs that run other code ------------------------------- #
    (rf"\bmshta{_EXE}.*(?:vbscript|javascript|about):|\bmsiexec{_EXE}.*(?:https?://|\\\\\S+\.msi)", "SEN-L007", "high", "Program run through a trusted Windows tool",
     ("T1218", "System Binary Proxy Execution")),
    (rf"\b(?:regsvr32|rundll32).*\bscrobj(?:\.dll)?\b|/i:\S+.*\bscrobj(?:\.dll)?\b|\bodbcconf{_EXE}.*regsvr|\binstallutil{_EXE}.*/logfile=|\bmsiexec{_EXE}.*\s[/-][yz]\s*\S+\.dll", "SEN-L007",
     "high", "Program run through a trusted Windows tool", ("T1218", "System Binary Proxy Execution")),
    (rf"\b(?:regasm|regsvcs|msbuild|installutil|control|wscript|cscript|rundll32|regsvr32){_EXE}.*(?:{_ODD})\S*\.(?:dll|exe|cpl|csproj|xml|proj|vbs|vbe|js|jse|wsf|sct|ocx|txt|dat|tmp)\b",
     "SEN-L007", "medium", "Windows tool ran a file from an unusual folder", ("T1218", "System Binary Proxy Execution")),
    (rf"\b(?:forfiles|ftp|scriptrunner|conhost|bash|wsl){_EXE}.*(?:/c\s+\S*(?:cmd|powershell|calc)|-appvscript|--headless\s+(?!--)|-s:\S+)", "SEN-L007", "medium",
     "Program run through a trusted Windows tool", ("T1202", "Indirect Command Execution")),
    (rf"\bdesktopimgdownldr{_EXE}.*/lockscreenurl:|\bcertutil{_EXE}.*[/-](?:verifyctl|url)\b.*https?://|\b(?:certreq|finger|expand|extrac32|print){_EXE}.*(?:-post\s|\\\\\S+\.(?:exe|dll))",
     "SEN-L007", "high", "System tool used to download", ("T1105", "Ingress Tool Transfer")),
    (rf"\bcertutil{_EXE}.*[/-](?:decode|encode|decodehex)\b", "SEN-L007", "medium", "File unpacked with a certificate tool", ("T1140", "Deobfuscate/Decode Files or Information")),
    (rf"\b(?:curl|wget){_EXE}.*https?://.*(?:{_ODD}|%temp%|%appdata%)", "SEN-L007", "medium", "File downloaded to an unusual folder", ("T1105", "Ingress Tool Transfer")),
    (r"^(?=[\s\S]*\b(?:powershell|pwsh)\b)[\s\S]*?(?:frombase64string|net\.webclient|downloadfile\(|\[(?:system\.)?reflection\.assembly\]::load|start-bitstransfer|\bbxor\b)", "SEN-L007",
     "high", "PowerShell command that fetches or unpacks code", ("T1059.001", "PowerShell")),
    (r"^(?=[\s\S]*\b(?:powershell|pwsh)\b)(?=[\s\S]*\s-w\S*\s+(?:h|1\b))(?=[\s\S]*\s-(?:nop|ep\b|ex\S*\s+(?:bypass|unrestricted)))", "SEN-L007", "medium", "PowerShell started without a window",
     ("T1564.003", "Hidden Window")),
    # --- Collecting --------------------------------------------------------- #
    (rf"\bnetsh{_EXE}.*\btrace\s+start\b|\bpktmon{_EXE}.*\bstart\b", "SEN-L007", "medium", "Network traffic was recorded", ("T1040", "Network Sniffing")),
    (rf"\b(?:rar|winrar|7z\w*){_EXE}\s*a\b.*\s-(?:hp|p)\S+", "SEN-L007", "medium", "Files packed with a password", ("T1560.001", "Archive via Utility")),
    (rf"\brclone{_EXE}.*\b(?:copy|sync)\b|\bpsr{_EXE}.*/start\b", "SEN-L007", "medium", "Data was collected or copied out", ("T1567.002", "Exfiltration to Cloud Storage")),
)


def _split(pattern: str, separator: str) -> list[str]:
    """Split a pattern at a separator that is not inside brackets."""
    parts, depth, start, i = [], 0, 0, 0
    while i < len(pattern):
        if pattern[i] == "\\":
            i += 2
        elif pattern[i] == "[":
            i = pattern.index("]", i + 2) + 1
        elif depth == 0 and pattern.startswith(separator, i):
            parts.append(pattern[start:i])
            i += len(separator)
            start = i
        else:
            depth += {"(": 1, ")": -1}.get(pattern[i], 0)
            i += 1
    return [*parts, pattern[start:]]


# "a.*b.*c" as three searches, one after the other: as one pattern, a command line made for it could keep it busy for minutes
_COMPILED = [
    ([[re.compile(step, re.IGNORECASE) for step in _split(way, ".*")] for way in _split(pattern, "|")], *rest) for pattern, *rest in _TABLE
]


def _fits(ways: list[list[re.Pattern]], command: str) -> bool:
    for steps in ways:
        position = 0
        for step in steps:
            match = step.search(command, position)
            if match is None:
                break
            position = match.end()
        else:
            return True
    return False


def match_command_line(event: LogEvent) -> Optional[Match]:
    """Return what the command line of a started program shows, or None."""
    fields = event.fields
    command = next((str(fields[name]) for name in COMMAND_FIELDS if fields.get(name)), "")[:4000]
    if not command:
        return None
    for ways, rule_id, severity, title, technique in _COMPILED:
        if _fits(ways, command):
            program = str(fields.get("Image") or fields.get("NewProcessName") or "")
            return Match(rule_id, severity, title, f"{name_of(program) or 'A program'} was started with this command.", technique,
                         {"command": command[:500], "program": program, "username": event.user or None})
    return None
