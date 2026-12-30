"""Rule catalogue and shared helpers for the detection engine."""

from __future__ import annotations

import hashlib
import math
from collections import Counter
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Iterable, Optional, Union

from sentinel.models.finding import Finding

RULE_VERSION = "1.0"

# Thresholds are multiplied by this: "high" sensitivity alerts sooner.
SENSITIVITY_LEVELS = {"low": 2.0, "normal": 1.0, "high": 0.5}


@dataclass(frozen=True)
class Rule:
    """Description of one detection rule."""

    rule_id: str
    name: str
    category: str
    technique: str  # MITRE ATT&CK technique ID
    technique_name: str
    source: str  # "logs", "network", or "both"
    meaning: str  # what a match may mean, and what to check next


_RULE_LIST = (
    Rule("SEN-L001", "Password brute force", "brute_force", "T1110.001", "Password Guessing", "logs",
         "Someone may be guessing passwords. Block the address and check whether any attempt succeeded."),
    Rule("SEN-L002", "Password spraying", "password_spraying", "T1110.003", "Password Spraying", "logs",
         "One address tried many accounts, which avoids lockouts. Review every targeted account."),
    Rule("SEN-L003", "Login after repeated failures", "possible_compromise", "T1078", "Valid Accounts", "logs",
         "A password may have been guessed. Treat the account as compromised until its owner confirms the login."),
    Rule("SEN-L004", "Web attack attempt", "web_attack", "T1190", "Exploit Public-Facing Application", "both",
         "A request carried an attack pattern. Check how the server answered and whether the application is patched."),
    Rule("SEN-L005", "Web content scanning", "web_scanning", "T1595.003", "Wordlist Scanning", "logs",
         "Many missing pages were requested, which is typical of tools that search for hidden files."),
    Rule("SEN-L006", "Known scanner user agent", "scanner_tool", "T1595.002", "Vulnerability Scanning", "both",
         "The client named itself as a security scanner. Confirm whether this was an approved test."),
    Rule("SEN-L007", "Suspicious command", "suspicious_command", "T1059", "Command and Scripting Interpreter", "logs",
         "The command matches one often used by attackers. Administrators sometimes use it too, so check who ran it."),
    Rule("SEN-L008", "Security log cleared", "log_tampering", "T1070.001", "Clear Windows Event Logs", "logs",
         "Clearing logs hides activity. Confirm who did it and collect copies from other systems."),
    Rule("SEN-L009", "Security control disabled", "defense_evasion", "T1562.001", "Disable or Modify Tools", "logs",
         "Protection was switched off or changed. Confirm that this was planned."),
    Rule("SEN-L010", "Account created", "account_created", "T1136", "Create Account", "logs",
         "New accounts can give an attacker lasting access. Confirm that it was requested."),
    Rule("SEN-L011", "Privileged group changed", "privilege_change", "T1098", "Account Manipulation", "logs",
         "An account gained extra rights. Confirm that the change was approved."),
    Rule("SEN-L012", "Service or scheduled task installed", "persistence", "T1543", "Create or Modify System Process", "logs",
         "Services and tasks can restart malware. Check the program path and who installed it."),
    Rule("SEN-L013", "Account locked out", "account_lockout", "T1110", "Brute Force", "logs",
         "Too many failed logins locked an account. Look for the address the attempts came from."),
    Rule("SEN-L014", "Repeated sudo failures", "privilege_escalation", "T1548.003", "Sudo and Sudo Caching", "logs",
         "A user repeatedly failed to gain administrator rights."),
    Rule("SEN-L015", "Direct root login", "root_login", "T1078.003", "Local Accounts", "logs",
         "Root logged in over the network. Prefer named accounts with sudo, and confirm this login."),
    Rule("SEN-L016", "Theft of passwords or tickets", "credential_theft", "T1003", "OS Credential Dumping", "logs",
         "Someone may have the passwords of this computer or domain. Isolate the computer and change the passwords."),
    Rule("SEN-L017", "Code injection", "code_injection", "T1055", "Process Injection", "logs",
         "Malware hides inside other programs. Debuggers and some security tools do this too, so check the source program."),
    Rule("SEN-L018", "Malware found by antivirus", "malware", "T1204", "User Execution", "logs",
         "Check that the file was removed, where it came from, and what ran before it was found."),
    Rule("SEN-L019", "Command tool started by an unusual program", "suspicious_process", "T1059", "Command and Scripting Interpreter", "logs",
         "Documents, web servers, and help files rarely start command tools for a good reason. Check the command."),
    Rule("SEN-L020", "Suspicious autostart or settings change", "persistence", "T1547", "Boot or Logon Autostart Execution", "logs",
         "The change can start a program by itself or raise its rights. Check the program and who made the change."),
    Rule("SEN-L021", "Remote control through file shares", "lateral_movement", "T1021.002", "SMB/Windows Admin Shares", "logs",
         "Attackers move between computers this way, and administrators use the same tools. Confirm who did it."),
    Rule("SEN-L022", "Unusual way to log in", "unusual_login", "T1550", "Use Alternate Authentication Material", "logs",
         "The login did not take the normal route. Confirm it with the account's owner."),
    Rule("SEN-L023", "Renamed system tool", "masquerading", "T1036.003", "Rename System Utilities", "logs",
         "Renaming a tool helps it to go unnoticed. Check where the file is and who started it."),
    Rule("SEN-L024", "Rights raised without permission", "privilege_escalation", "T1548", "Abuse Elevation Control Mechanism", "logs",
         "A program may have gained administrator or SYSTEM rights. Check the program and what it did afterwards."),
    Rule("SEN-L025", "Planted library or driver", "dll_hijacking", "T1574", "Hijack Execution Flow", "logs",
         "A trusted program can be tricked into running an attacker's file. Check who created the file and when."),
    Rule("SEN-L026", "Unusual network activity of a program", "unusual_connection", "T1071", "Application Layer Protocol", "logs",
         "The program may have been taken over. Look up the address, and check what else the program did."),
    Rule("SEN-L027", "Alert from Suricata", "ids_alert", "T1071", "Application Layer Protocol", "logs",
         "One of Suricata's rules matched network traffic. Check what the address did before and after."),
    Rule("SEN-L028", "Risky service reachable", "exposed_service", "T1210", "Exploitation of Remote Services", "logs",
         "Attackers look for this service. Close the port, or allow only the addresses that need it."),
    Rule("SEN-L029", "Login that does not fit the user's habits", "unusual_login", "T1078", "Valid Accounts", "logs",
         "The user normally logs in from elsewhere or at other hours. Travel and shift changes look the same, so ask the user."),
    Rule("SEN-L030", "Program seen for the first time", "unusual_program", "T1204", "User Execution", "logs",
         "New software installed for one user looks the same. Check who made the program and where it came from."),
    Rule("SEN-L031", "Program in an unusual place", "unusual_program", "T1036.005", "Match Legitimate Resource Name or Location", "logs",
         "Some installers run from temporary folders for a moment. Check who made the program, and look up its SHA-256."),
    Rule("SEN-L032", "Changed since the clean state", "changed", "T1547", "Boot or Logon Autostart Execution", "logs",
         "Updates and new software change a computer too. Check whether you or an update did this."),
    Rule("SEN-L033", "Probably malware", "malware", "T1204.002", "Malicious File", "logs",
         "Do not open the file. Look up its SHA-256, scan it with your antivirus, and find out how it got there."),
    Rule("SEN-N001", "Port scan", "port_scan", "T1046", "Network Service Discovery", "network",
         "One host tried many ports on another, usually to find services to attack."),
    Rule("SEN-N002", "Host sweep", "host_sweep", "T1018", "Remote System Discovery", "network",
         "One host tried the same port on many machines. This can be a worm or an attacker mapping the network."),
    Rule("SEN-N003", "SYN flood", "denial_of_service", "T1499.001", "OS Exhaustion Flood", "network",
         "Far more connections were opened than completed, which can exhaust a server."),
    Rule("SEN-N004", "Regular beaconing", "beaconing", "T1071", "Application Layer Protocol", "network",
         "Connections at steady intervals can be malware calling home. Updaters and monitoring look similar."),
    Rule("SEN-N005", "Possible DNS tunnelling", "dns_tunnelling", "T1071.004", "DNS", "network",
         "Many long, unique names under one domain can carry hidden data. Check who owns the domain."),
    Rule("SEN-N006", "Random-looking domains", "dga_domains", "T1568.002", "Domain Generation Algorithms", "network",
         "Malware may generate random domain names to find its server. Check the host that asked for them."),
    Rule("SEN-N007", "Unencrypted login", "cleartext_credentials", "T1040", "Network Sniffing", "network",
         "A login crossed the network unencrypted. Change that password and use an encrypted protocol."),
    Rule("SEN-N008", "Possible ARP spoofing", "arp_spoofing", "T1557.002", "ARP Cache Poisoning", "network",
         "Several devices claimed one IP address, which can mean traffic interception. Failover pairs also do this."),
    Rule("SEN-N009", "Large upload to the internet", "data_exfiltration", "T1048", "Exfiltration Over Alternative Protocol",
         "network", "Much more data was sent out than received. Backups and video calls look similar."),
    Rule("SEN-N010", "Port linked to attack tools", "suspicious_port", "T1571", "Non-Standard Port", "network",
         "A connection used a port that attack tools use by default. Check which program opened it."),
    Rule("SEN-N011", "Oversized ICMP traffic", "icmp_tunnelling", "T1095", "Non-Application Layer Protocol", "network",
         "Large ping packets can hide data. Network tests also use them."),
)
RULES: dict[str, Rule] = {rule.rule_id: rule for rule in _RULE_LIST}


def make_finding(
    rule_id: Union[str, Rule],
    scope: str,
    key: Iterable[Any],
    *,
    severity: str,
    confidence: str,
    title: str,
    explanation: str,
    observed: dict[str, Any],
    timestamp: Optional[str] = None,
    record_reference: Optional[str] = None,
    event_ids: Optional[list[str]] = None,
    technique: Optional[tuple[str, str]] = None,
) -> Finding:
    """Build a finding whose ID is the same each time the evidence is scanned."""
    rule = rule_id if isinstance(rule_id, Rule) else RULES[rule_id]
    rule_id = rule.rule_id
    digest = hashlib.sha256("|".join([rule_id, scope, *map(str, key)]).encode("utf-8", "replace")).hexdigest()[:20]
    technique_id, technique_name = technique or (rule.technique, rule.technique_name)
    return Finding(
        finding_id=f"det-{digest}",
        category=rule.category,
        severity=severity,
        confidence=confidence,
        title=title[:300],
        explanation=explanation,
        observed_data={**observed, "mitre_technique": technique_id, "mitre_name": technique_name},
        interpretation=rule.meaning,
        related_event_ids=(event_ids or [])[:50],
        record_reference=record_reference,
        detection_rule=rule_id,
        rule_version=RULE_VERSION,
        timestamp=timestamp,
        source_ip=observed.get("source_ip"),
        username=observed.get("username"),
        hostname=observed.get("hostname"),
    )


def threshold(base: int, sensitivity: str) -> int:
    """Scale a count threshold by the chosen sensitivity."""
    return max(2, round(base * SENSITIVITY_LEVELS.get(sensitivity, 1.0)))


def entropy(text: str) -> float:
    """Return the Shannon entropy of ``text`` in bits per character."""
    if not text:
        return 0.0
    return -sum(n / len(text) * math.log2(n / len(text)) for n in Counter(text).values())


def densest_window(times: list[float], seconds: float) -> int:
    """Return the most events that fall inside any window of ``seconds``."""
    ordered = sorted(times)
    best = start = 0
    for end, value in enumerate(ordered):
        while value - ordered[start] > seconds:
            start += 1
        best = max(best, end - start + 1)
    return best


def iso(epoch: Optional[float]) -> Optional[str]:
    """Format epoch seconds as ISO 8601, or return None."""
    if epoch is None:
        return None
    try:
        return datetime.fromtimestamp(epoch, tz=timezone.utc).isoformat()
    except (OverflowError, OSError, ValueError):
        return None
