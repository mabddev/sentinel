"""Sanitized sample log fixtures for SENTINEL tests.

All data is synthetic — no real credentials, private logs, or personal info.
"""

# JSONL log sample (auth events)
JSONL_SAMPLE = """{"timestamp": "2026-12-28T10:30:00Z", "platform": "linux", "source": "ssh", "event_type": "authentication", "event_id": "sshd", "severity": "info", "source_ip": "192.0.2.10", "username": "admin", "hostname": "server01", "message": "Accepted publickey for admin from 192.0.2.10 port 22 ssh2"}
{"timestamp": "2026-12-28T10:31:00Z", "platform": "linux", "source": "ssh", "event_type": "authentication", "event_id": "sshd", "severity": "warning", "source_ip": "198.51.100.5", "username": "root", "hostname": "server01", "message": "Failed password for root from 198.51.100.5 port 22 ssh2"}
{"timestamp": "2026-12-28T10:32:00Z", "platform": "linux", "source": "ssh", "event_type": "authentication", "event_id": "sshd", "severity": "warning", "source_ip": "198.51.100.5", "username": "root", "hostname": "server01", "message": "Failed password for root from 198.51.100.5 port 22 ssh2"}
"""

# JSON array sample (windows events)
JSON_ARRAY_SAMPLE = """[
  {"timestamp": "2026-12-28T10:30:00Z", "platform": "windows", "source": "security", "event_type": "authentication", "event_id": "4625", "severity": "warning", "source_ip": "192.0.2.10", "username": "example", "hostname": "WORKSTATION-01", "message": "Failed login"},
  {"timestamp": "2026-12-28T10:35:00Z", "platform": "windows", "source": "system", "event_type": "service_changes", "event_id": "7036", "severity": "info", "hostname": "WORKSTATION-01", "message": "Service started"}
]
"""

# CSV sample
CSV_SAMPLE = """timestamp,platform,source,event_type,event_id,severity,source_ip,username,hostname,message
2026-12-28T10:30:00Z,linux,sshd,authentication,sshd,info,192.0.2.10,admin,server01,Accepted publickey
2026-12-28T10:31:00Z,linux,sshd,authentication,sshd,warning,198.51.100.5,root,server01,Failed password
"""

# Syslog RFC 3164 sample
SYSLOG_RFC3164 = """<34>Dec 28 10:30:00 server01 sshd[1234]: Accepted publickey for admin from 192.0.2.10 port 22 ssh2
<34>Dec 28 10:31:00 server01 sshd[1235]: Failed password for root from 198.51.100.5 port 22 ssh2
"""

# Syslog RFC 5424 sample
SYSLOG_RFC5424 = """<34>1 2026-12-28T10:30:00Z server01 sshd 1234 - [exampleSDID@32473] Accepted publickey for admin
<34>1 2026-12-28T10:31:00Z server01 sshd 1235 - - Failed password for root from 198.51.100.5
"""

# Plain text sample
TEXT_SAMPLE = """Dec 28 10:30:00 server01 sshd[1234]: Accepted publickey for admin from 192.0.2.10 port 22 ssh2
some random log line without structure
2026-12-28 10:35:00 ERROR connection failed from 10.0.0.1 to 10.0.0.2
"""

# Malformed JSON (should degrade gracefully, not crash)
MALFORMED_JSON = """{"timestamp": "2026-12-28T10:30:00Z", "username": "admin"}
this is not json
{"broken": incomplete json
"""
