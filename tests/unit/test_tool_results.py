"""Opening what Suricata and Nmap saved."""

from __future__ import annotations

import json

from sentinel.core.database import init_database
from sentinel.modules.correlation.story import build_stories
from sentinel.modules.detection import DetectionService
from sentinel.modules.logs.importer import LogImporter
from sentinel.modules.logs.preset import build_default_registry

NMAP = """<?xml version="1.0"?><!DOCTYPE nmaprun><nmaprun scanner="nmap" start="1768467600">
<host endtime="1768467660"><address addr="10.0.0.20" addrtype="ipv4"/><hostnames><hostname name="web1"/></hostnames><ports>
<port protocol="tcp" portid="22"><state state="open"/><service name="ssh" product="OpenSSH" version="8.2"/></port>
<port protocol="tcp" portid="6379"><state state="open"/></port>
<port protocol="tcp" portid="2323"><state state="open"/><service name="telnet"/></port>
<port protocol="tcp" portid="23"><state state="closed"/><service name="telnet"/></port></ports></host></nmaprun>"""


def _alert(second: int, signature: str, **alert) -> str:
    return json.dumps({
        "timestamp": f"2026-01-15T09:00:{second:02d}.123456+0000", "event_type": "alert", "src_ip": "203.0.113.66", "src_port": 4444,
        "dest_ip": "10.0.0.20", "dest_port": 80, "proto": "TCP", "alert": {"signature": signature, "signature_id": 1, **alert},
    })


def _open(tmp_path, name: str, text: str):
    db, file = tmp_path / "s.db", tmp_path / name
    init_database(db)
    file.write_text(text, encoding="utf-8")
    evidence = LogImporter(build_default_registry(), db).import_file(file)
    return evidence, DetectionService(db).scan_logs(evidence.id)


def test_suricata_alerts_become_findings_and_a_story(tmp_path):
    flow = json.dumps({"timestamp": "2026-01-15T09:00:00.000000+0000", "event_type": "flow", "src_ip": "10.0.0.5", "dest_ip": "10.0.0.1"})
    web = {"category": "Web Application Attack", "severity": 1}
    named = {"category": "Misc activity", "severity": 3,
             "metadata": {"mitre_technique_id": ["T1071.001"], "mitre_technique_name": ["Web_Protocols"]}}
    evidence, findings = _open(tmp_path, "eve.json", "\n".join(
        [flow, _alert(1, "ET SQLi", **web), _alert(2, "ET SQLi", **web), _alert(9, "ET C2", **named)]))
    assert evidence.record_count == 4
    found = {f.title: f for f in findings if f.detection_rule == "SEN-L027"}
    assert set(found) == {"Suricata: ET SQLi", "Suricata: ET C2"}
    first, second = found["Suricata: ET SQLi"], found["Suricata: ET C2"]
    assert (first.severity, first.observed_data["alerts"], first.observed_data["mitre_technique"]) == ("high", 2, "T1190")
    assert (second.severity, second.observed_data["mitre_name"]) == ("low", "Web Protocols")
    assert first.source_ip == "203.0.113.66" and first.observed_data["destination_ip"] == "10.0.0.20"
    assert len(build_stories(findings)[0].steps) == 2


def test_nmap_results_list_ports_and_risky_services(tmp_path):
    evidence, findings = _open(tmp_path, "scan.xml", NMAP)
    assert (evidence.parser_name, evidence.record_count) == ("nmap", 3)
    assert sorted(f.title for f in findings) == ["Redis is reachable on 10.0.0.20", "Telnet is reachable on 10.0.0.20"]
    assert build_stories(findings) == []  # an open port is a weakness, not something an attacker did


def test_damaged_nmap_file_is_explained(tmp_path):
    evidence, findings = _open(tmp_path, "scan.xml", NMAP[:-40])
    assert evidence.record_count in (0, 3) and "Invalid XML" in evidence.diagnostics[0]
