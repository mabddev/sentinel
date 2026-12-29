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

# (name, severity, technique, pattern) checked against commands in log text
COMMANDS = (
    ("Encoded PowerShell command", "high", ("T1059.001", "PowerShell"),
     re.compile(r"\b(?:powershell|pwsh)(?:\.exe)?\b[^\n]{0,200}?\s-e(?:nc|ncodedcommand|c)?\s+[A-Za-z0-9+/=]{16,}", _I)),
    ("PowerShell download and run", "high", ("T1105", "Ingress Tool Transfer"),
     re.compile(r"\b(?:iex|invoke-expression)\b[^\n]{0,200}(?:downloadstring|invoke-webrequest|\biwr\b|https?://)"
                r"|(?:downloadstring|\biwr\b)[^\n]{0,200}\|\s*(?:iex|invoke-expression)", _I)),
    ("Credential dumping tool", "critical", ("T1003", "OS Credential Dumping"),
     re.compile(r"\bmimikatz\b|\bsekurlsa\b|\bprocdump\b[^\n]{0,80}\blsass\b|\bcomsvcs\.dll\b[^\n]{0,40}\bminidump\b", _I)),
    ("Backup copies deleted", "critical", ("T1490", "Inhibit System Recovery"),
     re.compile(r"\bvssadmin(?:\.exe)?\b[^\n]{0,40}\bdelete\b|\bwbadmin\b[^\n]{0,40}\bdelete\b"
                r"|\bbcdedit\b[^\n]{0,80}\brecoveryenabled\s+no\b", _I)),
    ("Reverse shell", "critical", ("T1059.004", "Unix Shell"),
     re.compile(r"/dev/(?:tcp|udp)/[\w.]+/\d+|\bn(?:c|cat|etcat)\b[^\n]{0,60}\s-[a-z]*e[a-z]*\s+\S*(?:sh|cmd)\b"
                r"|\bsocat\b[^\n]{0,80}\bexec:", _I)),
    ("Download piped to a shell", "high", ("T1105", "Ingress Tool Transfer"),
     re.compile(r"\b(?:curl|wget)\b[^\n|]{0,300}\|\s*(?:sudo\s+)?(?:ba|z|da)?sh\b", _I)),
    ("System tool used to download", "high", ("T1105", "Ingress Tool Transfer"),
     re.compile(r"\bcertutil(?:\.exe)?\b[^\n]{0,80}-urlcache|\bbitsadmin\b[^\n]{0,80}/transfer"
                r"|\b(?:mshta|regsvr32)(?:\.exe)?\b[^\n]{0,80}https?://", _I)),
    ("Shell history erased", "medium", ("T1070.003", "Clear Command History"),
     re.compile(r"\bhistory\s+-c\b|\bunset\s+HISTFILE\b|(?:rm|shred)\b[^\n]{0,40}\.bash_history", _I)),
    ("Protection switched off", "high", ("T1562.001", "Disable or Modify Tools"),
     re.compile(r"set-mppreference[^\n]{0,80}-disable\w+\s+\$?true|\bsetenforce\s+0\b|\bufw\s+disable\b"
                r"|\bnetsh\b[^\n]{0,60}\bstate\s+off\b|\bsystemctl\s+(?:stop|disable)\s+(?:auditd|firewalld|ufw)\b", _I)),
)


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
    for name, severity, technique, pattern in COMMANDS:
        if pattern.search(text):
            return name, severity, technique
    return None
