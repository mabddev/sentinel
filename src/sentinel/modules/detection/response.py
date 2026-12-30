"""What to do about a finding, with commands to copy.  SENTINEL never runs them itself."""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from typing import Any, Mapping, Optional


@dataclass(frozen=True)
class Advice:
    """One step, with a command for each system where one helps."""

    text: str
    windows: str = ""
    linux: str = ""


# Values from logs are written by attackers too, so only harmless characters may enter a command.
_INSIDE = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "fc00::/7", "fe80::/10")]
_NAME_RE = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.@-]{0,63}")

_STEPS = {
    "block": Advice(
        "Block the address {ip} at the firewall.",
        'New-NetFirewallRule -DisplayName "Blocked {ip}" -Direction Inbound -RemoteAddress {ip} -Action Block', "sudo {iptables} -I INPUT -s {ip} -j DROP",
    ),
    "block_out": Advice(
        "Stop connections to {target}.",
        'New-NetFirewallRule -DisplayName "Blocked {target}" -Direction Outbound -RemoteAddress {target} -Action Block',
        "sudo {iptables_target} -I OUTPUT -d {target} -j DROP",
    ),
    "logins": Advice(
        "See who has logged in recently, and from where.",
        "Get-WinEvent -FilterHashtable @{{LogName='Security'; Id=4624}} -MaxEvents 50 | Format-List TimeCreated, Message", "last -Fi | head -50",
    ),
    "lock": Advice(
        "Lock the account {user} until its owner confirms the activity.",
        "Disable-LocalUser -Name '{user}'", "sudo usermod --lock --expiredate 1 '{user}'",
    ),
    "password": Advice("Change the password of {user} from a clean computer, and end its sessions.", "", "sudo pkill -KILL -u '{user}'"),
    "mfa": Advice("Require a second factor, or key-based logins, for access from outside."),
    "sessions": Advice("Look for programs that hold a connection open.", "Get-NetTCPConnection -State Established | Sort-Object RemoteAddress",
                       "sudo ss -tunp state established"),
    "isolate": Advice("Disconnect {host} from the network, but leave it on, so its memory can still be examined."),
    "program": Advice("Find the program that did this, and check its publisher and SHA-256 before you remove it.",
                      "Get-Process | Sort-Object StartTime -Descending | Select-Object -First 30 Id, Name, Path, StartTime", "ps -eo pid,lstart,user,cmd --sort=-lstart | head -30"),
    "autostart": Advice("Check what starts by itself.",
                        "Get-ScheduledTask | Where-Object State -ne Disabled; Get-CimInstance Win32_StartupCommand", "systemctl list-timers --all; sudo ls -la /etc/cron* /var/spool/cron"),
    "admins": Advice("Check who is an administrator, and remove accounts that do not belong.", "Get-LocalGroupMember -Group Administrators",
                     "getent group sudo wheel admin"),
    "protection": Advice("Turn the protection on again and run a full scan.", "Set-MpPreference -DisableRealtimeMonitoring $false; Start-MpScan -ScanType FullScan",
                         "systemctl status auditd rsyslog"),
    "logs": Advice("Collect the logs of other systems for the same time. The local ones may be incomplete."),
    "all_passwords": Advice("Assume that every password used on {host} is known. Change them all, administrators first."),
    "web": Advice("Check how the server answered, update the application, and look for new files in the web folder.", "",
                  "sudo find /var/www -type f -mtime -7 -ls"),
    "service": Advice("Close the port if nobody needs it from outside, or allow only known addresses.", "Get-NetTCPConnection -State Listen", "sudo ss -tlnp"),
    "encrypt": Advice("Change the password that was sent, and move the service to an encrypted protocol such as SSH or HTTPS."),
    "domain": Advice("Block the domain {domain} in your DNS server or filter, and find which program asked for it."),
    "switch": Advice("Compare the hardware addresses with your devices, and turn on ARP protection in the network switch.", "arp -a", "ip neigh"),
    "backup": Advice("Check that your backups are intact, and keep one offline."),
    "owner": Advice("Ask the owner of the account or computer whether they did this."),
}
_BY_RULE = {
    "SEN-L001": "block logins mfa", "SEN-L002": "block logins mfa", "SEN-L003": "lock password block sessions logins",
    "SEN-L004": "web block", "SEN-L005": "block web", "SEN-L006": "block web", "SEN-L007": "isolate program sessions",
    "SEN-L008": "logs owner admins", "SEN-L009": "protection owner program", "SEN-L010": "owner lock admins", "SEN-L011": "owner admins lock",
    "SEN-L012": "autostart program owner", "SEN-L013": "owner logins", "SEN-L014": "owner admins", "SEN-L015": "owner block logins",
    "SEN-L016": "all_passwords isolate program", "SEN-L017": "isolate program sessions", "SEN-L018": "protection program", "SEN-L019": "isolate program sessions",
    "SEN-L020": "autostart program", "SEN-L021": "owner logins isolate", "SEN-L022": "sessions program block", "SEN-L023": "program isolate",
    "SEN-L024": "program admins isolate", "SEN-L025": "program isolate", "SEN-L026": "sessions program isolate", "SEN-L027": "block sessions program",
    "SEN-L028": "service", "SEN-L029": "owner logins lock", "SEN-L030": "program owner", "SEN-L031": "program sessions isolate", "SEN-L032": "owner autostart program", "SEN-L033": "protection isolate program",
    "SEN-N001": "block service", "SEN-N002": "isolate program", "SEN-N003": "block service", "SEN-N004": "block_out sessions isolate",
    "SEN-N005": "domain isolate program", "SEN-N006": "domain program", "SEN-N007": "encrypt", "SEN-N008": "switch", "SEN-N009": "block_out program owner",
    "SEN-N010": "block_out sessions program", "SEN-N011": "block_out program",
}
_BY_TACTIC = {  # for rules from Sigma and your own rules: ATT&CK technique -> steps
    "T1110": "block logins mfa", "T1078": "lock logins", "T1003": "all_passwords isolate", "T1486": "isolate backup", "T1490": "isolate backup",
    "T1562": "protection owner", "T1070": "logs owner", "T1053": "autostart program", "T1547": "autostart program", "T1543": "autostart program",
    "T1136": "owner admins", "T1098": "owner admins", "T1190": "web block", "T1071": "block_out sessions program", "T1021": "owner logins",
}


def _address(value: Any) -> Optional[ipaddress._BaseAddress]:
    try:
        ip = ipaddress.ip_address(str(value))
    except ValueError:
        return None
    return None if ip.is_loopback or ip.is_unspecified or ip.is_multicast or "%" in str(ip) else ip


def advice_for(finding: Mapping[str, Any]) -> list[dict[str, str]]:
    """Return the next steps for a finding, each with ``text``, ``windows``, and ``linux``.

    A step about an address or account is left out if the finding names none.
    """
    seen = finding.get("observed_data") or {}
    rule, technique = str(finding.get("detection_rule") or ""), str(seen.get("mitre_technique") or "").partition(".")[0]
    names = _BY_RULE.get(rule) or ("block sessions program" if rule.startswith("SEN-I") else _BY_TACTIC.get(technique, "owner program logs"))
    ip, target = _address(seen.get("source_ip")), _address(seen.get("destination_ip"))
    user, domain, host = (str(seen.get(k) or "") for k in ("username", "domain", "hostname"))
    values = {
        "ip": ip, "iptables": "ip6tables" if ip and ip.version == 6 else "iptables",
        "target": target, "iptables_target": "ip6tables" if target and target.version == 6 else "iptables",
        "user": user.rpartition("\\")[2], "domain": domain, "host": host or "the computer",
    }
    steps = []
    for name in names.split():
        step = _STEPS[name]
        if ("{ip}" in step.text and not ip) or ("{target}" in step.text and not target) or ("{domain}" in step.text and not domain):
            continue
        if "{user}" in step.text and not user:
            continue
        safe = "{user}" not in step.windows + step.linux or _NAME_RE.fullmatch(values["user"])
        text = step.text.format(**values)
        if name == "block" and ip and any(ip in network for network in _INSIDE if network.version == ip.version):
            text += " It is inside your network, so find that device first: it may be a victim too."
        steps.append({"text": text, "windows": step.windows.format(**values) if safe else "", "linux": step.linux.format(**values) if safe else ""})
    return steps


def system_of(finding: Mapping[str, Any]) -> str:
    """Guess whether the evidence is from Windows or Linux, or return an empty string."""
    source, seen = str(finding.get("source_file") or "").lower(), str(finding.get("observed_data") or {})
    if ".evtx" in source or source.startswith("windows ") or "'event_id'" in seen:
        return "windows"
    known = ("auth.log", "secure", "syslog", "audit.log", "journal", "btmp", "wtmp", "messages")
    return "linux" if any(name in source for name in known) or "sshd" in seen else ""


def advice_text(finding: Mapping[str, Any]) -> str:
    """Return the next steps as plain text."""
    system, lines = system_of(finding), []
    for number, step in enumerate(advice_for(finding), 1):
        lines.append(f"{number}. {step['text']}")
        for key, label in (("windows", "PowerShell"), ("linux", "Linux")):
            if step[key] and system in ("", key):
                lines.append(f"   {label}: {step[key]}")
    return "\n".join(lines)
