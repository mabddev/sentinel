"""Rules for the saved results of other tools: Suricata alerts and Nmap scans."""

from __future__ import annotations

from typing import Any, Optional

# Suricata priorities: 1 is the most serious.
_SEVERITY = {1: "high", 2: "medium"}
# Words in Suricata's alert category -> ATT&CK technique
_TECHNIQUES = (
    ("web application attack", ("T1190", "Exploit Public-Facing Application")),
    ("network scan", ("T1046", "Network Service Discovery")),
    ("command and control", ("T1071", "Application Layer Protocol")),
    ("trojan", ("T1071", "Application Layer Protocol")),
    ("privilege gain", ("T1190", "Exploit Public-Facing Application")),
    ("denial of service", ("T1499", "Endpoint Denial of Service")),
    ("credential", ("T1110", "Brute Force")),
)
# Services that attackers look for: some need no password, others send it unencrypted
_RISKY_PORTS = {
    "21": "FTP", "23": "Telnet", "445": "Windows file sharing", "512": "Remote execution", "513": "Remote login", "514": "Remote shell",
    "2375": "Docker control", "3389": "Remote Desktop", "5900": "VNC", "6379": "Redis", "9200": "Elasticsearch", "11211": "Memcached",
    "27017": "MongoDB",
}
_RISKY_SERVICES = {
    "ftp": "FTP", "telnet": "Telnet", "microsoft-ds": "Windows file sharing", "ms-wbt-server": "Remote Desktop", "vnc": "VNC",
    "redis": "Redis", "mongodb": "MongoDB", "memcached": "Memcached", "docker": "Docker control",
}


def suricata_alert(fields: dict[str, Any]) -> Optional[tuple[str, str, Optional[tuple[str, str]], str]]:
    """Return ``(signature, severity, technique, category)`` of an alert from ``eve.json``."""
    alert = fields.get("alert")
    if fields.get("event_type") != "alert" or not isinstance(alert, dict) or not alert.get("signature"):
        return None
    category = str(alert.get("category") or "")[:120]
    technique = next((t for words, t in _TECHNIQUES if words in category.lower()), None)
    metadata = alert.get("metadata")
    if isinstance(metadata, dict) and (ids := metadata.get("mitre_technique_id")):  # some rules name the technique
        names = metadata.get("mitre_technique_name")
        technique = (_first(ids), _first(names).replace("_", " "))
    return str(alert["signature"])[:200], _SEVERITY.get(alert.get("severity"), "low"), technique, category


def _first(value: Any) -> str:
    return str((value[0] if value else "") if isinstance(value, list) else value or "")


def risky_service(fields: dict[str, Any]) -> Optional[str]:
    """Name the service behind an open TCP port if it should rarely be reachable."""
    if fields.get("event_type") != "open_port" or fields.get("protocol") != "tcp":
        return None
    return _RISKY_SERVICES.get(str(fields.get("service") or "").lower()) or _RISKY_PORTS.get(str(fields.get("port")))
