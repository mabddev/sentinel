"""Text patterns used by the detection rules."""

from __future__ import annotations

import re
from typing import Optional
from urllib.parse import unquote_plus

_I = re.IGNORECASE

# (name, severity, pattern) checked against decoded web requests
WEB_ATTACKS = (
    ("Log4Shell / JNDI injection", "critical", re.compile(r"\$\{(?:jndi:|(?:lower|upper|env|sys|::-)[^}]{0,40}\}?)", _I)),
    ("Command injection", "high", re.compile(
        r"(?:[;|`]|\$\(|&&)\s*(?:cat|id|whoami|uname|wget|curl|nc|bash|sh|ping|powershell)\b", _I)),
    ("SQL injection", "high", re.compile(
        r"union\s+(?:all\s+)?select\b|['\"]\s*(?:or|and)\s+['\"]?\w+['\"]?\s*(?:=|like)|\b(?:or|and)\s+(\d+)\s*=\s*\1\b"
        r"|\bsleep\s*\(\s*\d|\bbenchmark\s*\(|\bwaitfor\s+delay\b|information_schema|;\s*drop\s+table|xp_cmdshell", _I)),
    ("Path traversal", "high", re.compile(
        r"(?:\.\.[/\\]){2,}|/etc/(?:passwd|shadow)\b|\bwin\.ini\b|php://(?:filter|input)", _I)),
    ("Cross-site scripting", "medium", re.compile(r"<\s*script\b|\bon(?:error|load|mouseover)\s*=|javascript:", _I)),
    ("Web shell access", "high", re.compile(r"/(?:c99|r57|b374k|wso|webshell|cmd|shell)\.(?:php|jsp|jspx|asp|aspx)\b", _I)),
    ("Sensitive file probe", "medium", re.compile(
        r"/\.(?:env|git/(?:config|head)|aws/credentials|ssh/)|/wp-config\.php|/\.?htpasswd\b", _I)),
)

SCANNER_AGENTS = re.compile(
    r"\b(sqlmap|nikto|nmap|masscan|zgrab|gobuster|dirbuster|dirb|feroxbuster|ffuf|wfuzz|wpscan|nuclei|"
    r"acunetix|nessus|openvas|w3af|havij|hydra|whatweb)\b", _I)

# (name, severity, technique, words, pattern) checked against commands in log text.
# Every match contains at least one of the words, so the slower pattern runs only if one is there.
COMMANDS = (
    ("Encoded PowerShell command", "high", ("T1059.001", "PowerShell"),
     "powershell pwsh",
     re.compile(r"\b(?:powershell|pwsh)(?:\.exe)?\b[^\n]{0,200}?\s-e(?:nc|ncodedcommand|c)?\s+[A-Za-z0-9+/=]{16,}", _I)),
    ("PowerShell download and run", "high", ("T1105", "Ingress Tool Transfer"),
     "iex invoke-expression",
     re.compile(r"\b(?:iex|invoke-expression)\b[^\n]{0,200}(?:downloadstring|invoke-webrequest|\biwr\b|https?://)"
                r"|(?:downloadstring|\biwr\b)[^\n]{0,200}\|\s*(?:iex|invoke-expression)", _I)),
    ("Credential dumping tool", "critical", ("T1003", "OS Credential Dumping"),
     "mimikatz sekurlsa procdump comsvcs.dll ntdsutil save dumpert rubeus kekeo lazagne safetykatz sharpdump get-keepassdatabasekey invoke-kerberoast",
     re.compile(r"\bmimikatz\b|\bsekurlsa\b|\bprocdump(?:64)?\b[^\n]{0,80}\blsass\b|\bcomsvcs\.dll\b[^\n]{0,40}(?:\bminidump\b|#24)"
                r"|\bntdsutil\b[^\n]{0,80}\bifm\b|\breg(?:\.exe)?\s+save\s+\"?hk(?:lm|ey_local_machine)\\(?:sam|security|system)\b"
                r"|\b(?:outflank-)?dumpert\b|\b(?:rubeus|kekeo|lazagne|safetykatz|sharpdump|get-keepassdatabasekey|invoke-kerberoast)\b", _I)),
    ("Backup copies deleted", "critical", ("T1490", "Inhibit System Recovery"),
     "vssadmin wbadmin bcdedit",
     re.compile(r"\bvssadmin(?:\.exe)?\b[^\n]{0,40}\bdelete\b|\bwbadmin\b[^\n]{0,40}\bdelete\b"
                r"|\bbcdedit\b[^\n]{0,80}\brecoveryenabled\s+no\b", _I)),
    ("Reverse shell", "critical", ("T1059.004", "Unix Shell"),
     "/dev/tcp/ /dev/udp/ nc netcat exec:",
     re.compile(r"/dev/(?:tcp|udp)/[\w.]+/\d+|\bn(?:c|cat|etcat)\b[^\n]{0,60}\s-[a-z]*e[a-z]*\s+\S*(?:sh|cmd)\b"
                r"|\bsocat\b[^\n]{0,80}\bexec:", _I)),
    ("Download piped to a shell", "high", ("T1105", "Ingress Tool Transfer"),
     "curl wget",
     re.compile(r"\b(?:curl|wget)\b[^\n|]{0,300}\|\s*(?:sudo\s+)?(?:ba|z|da)?sh\b", _I)),
    ("System tool used to download", "high", ("T1105", "Ingress Tool Transfer"),
     "certutil bitsadmin mshta regsvr32",
     re.compile(r"\bcertutil(?:\.exe)?\b[^\n]{0,80}-urlcache|\bbitsadmin\b[^\n]{0,80}/transfer"
                r"|\b(?:mshta|regsvr32)(?:\.exe)?\b[^\n]{0,80}https?://", _I)),
    ("Attack tool", "high", ("T1059.001", "PowerShell"),
     "invoke- sharphound powersploit winpwnage sharprdp",
     re.compile(r"\binvoke-(?:bloodhound|userhunter|reflectivepeinjection|psinject|shellcode|wmimethod\s[^\n]{0,80}-computername|smbexec|"
                r"dcsync|tokenmanipulation|loginprompt|sharefinder)\b|\bsharphound\b|\bpowersploit\b|\bwinpwnage\b|\bsharprdp\b", _I)),
    ("Remote command with hidden output", "high", ("T1021.002", "SMB/Windows Admin Shares"),
     "/q",
     re.compile(r"\bcmd(?:\.exe)?\"?\s+/q\s+/c\b[^\n]{0,400}\\\\(?:127\.0\.0\.1|localhost)\\\w+\$", _I)),
    ("Network tunnel", "high", ("T1572", "Protocol Tunneling"),
     "plink ssh portproxy",
     re.compile(r"\b(?:plink|ssh)(?:\.exe)?\b[^\n]{0,120}\s-R\s+\S*\d+:|\bnetsh\b[^\n]{0,40}\bportproxy\s+add\b")),
    ("Program run through a trusted Windows tool", "medium", ("T1218", "System Binary Proxy Execution"),
     "rundll32 pcalua vshadow mavinject /i:http cmstp wmic /root, /e:",
     re.compile(r"\brundll32(?:\.exe)?\b[^\n]{0,80}(?:javascript:|(?:url|ieframe|shdocvw)\.dll\"?,\s*(?:openurl|fileprotocolhandler)|"
                r"zipfldr\.dll\"?,\s*routethecall|(?:ie)?advpack\.dll\"?,\s*(?:launchinfsection|registerocx)|pcwutl\.dll)"
                r"|\bpcalua(?:\.exe)?\"?\s+-a\b|\bvshadow\b[^\n]{0,40}-exec=|\bmavinject\b[^\n]{0,60}/injectrunning"
                r"|\s/i:https?://|\bcmstp(?:\.exe)?\"?\s[^\n]{0,40}/s\b|\bwmic\b[^\n]{0,120}/format:\S*https?:"
                r"|\bexplorer(?:\.exe)?\"?\s+/root,\"?[a-z]:\\|\s//?e:\s?(?:vbs|vbscript|jscript(?:\.encode)?|\{)", _I)),
    ("Windows files replaced with an update tool", "high", ("T1548.002", "Bypass User Account Control"),
     "wusa",
     re.compile(r"\bwusa(?:\.exe)?\"?\s[^\n]{0,200}/extract:", _I)),
    ("Command run through WMI", "medium", ("T1047", "Windows Management Instrumentation"),
     "wmic",
     re.compile(r"\bwmic\b[^\n]{0,200}\bprocess\b[^\n]{0,20}\bcall\b[^\n]{0,10}\bcreate\b", _I)),
    ("Event log cleared by command", "high", ("T1070.001", "Clear Windows Event Logs"),
     "wevtutil clear-eventlog",
     re.compile(r"\bwevtutil(?:\.exe)?\"?\s+(?:cl|clear-log)\b|\bclear-eventlog\b", _I)),
    ("Account made administrator", "high", ("T1098", "Account Manipulation"),
     "localgroup",
     re.compile(r"\bnet1?(?:\.exe)?\"?\s+localgroup\s+\"?administrators\"?\s[^\n]{0,80}/add\b", _I)),
    ("Shell history erased", "medium", ("T1070.003", "Clear Command History"),
     "history histfile",
     re.compile(r"\bhistory\s+-c\b|\bunset\s+HISTFILE\b|(?:rm|shred)\b[^\n]{0,40}\.bash_history", _I)),
    ("Protection switched off", "high", ("T1562.001", "Disable or Modify Tools"),
     "set-mppreference setenforce ufw netsh enablelua auditpol systemctl",
     re.compile(r"set-mppreference[^\n]{0,80}-disable\w+\s+\$?true|\bsetenforce\s+0\b|\bufw\s+disable\b"
                r"|\bnetsh\b[^\n]{0,60}\bstate\s+off\b|\bEnableLUA\b[^\n]{0,40}/d\s+(?:0x)?0\b|\bauditpol\b[^\n]{0,80}(?:/clear|:disable)|\bsystemctl\s+(?:stop|disable)\s+(?:auditd|firewalld|ufw)\b", _I)),
)


_COMMANDS = [(name, severity, technique, words.split(), pattern) for name, severity, technique, words, pattern in COMMANDS]


def decode_request(text: str) -> str:
    """Undo URL encoding twice, because attackers double-encode to hide."""
    return unquote_plus(unquote_plus(text))


def match_web_attack(request: str) -> Optional[tuple[str, str]]:
    """Return ``(attack name, severity)`` for the first matching pattern."""
    decoded = decode_request(request)
    for name, severity, pattern in WEB_ATTACKS:
        if pattern.search(decoded):
            return name, severity
    return None


def match_command(text: str) -> Optional[tuple[str, str, tuple[str, str]]]:
    """Return ``(name, severity, technique)`` for the first suspicious command."""
    lower = text.lower()
    for name, severity, technique, words, pattern in _COMMANDS:
        if any(word in lower for word in words) and pattern.search(text):
            return name, severity, technique
    return None
