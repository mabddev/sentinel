"""Normalized event data contract.

Every supported log parser produces a :class:`NormalizedEvent`.  Fields not
available from a given source are ``None`` (never fabricated).  Source-specific
fields are preserved in ``source_specific`` in addition to the normalized set.

See project specification section 6.1.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Optional


@dataclass
class NormalizedEvent:
    """A normalized representation of a single log event."""

    timestamp: Optional[str] = None  # ISO 8601, timezone-aware where known
    platform: Optional[str] = None  # "windows" | "linux" | None
    source: Optional[str] = None  # e.g. "security", "syslog", "auth.log"
    event_type: Optional[str] = None  # e.g. "authentication", "process_execution"
    event_id: Optional[str] = None  # e.g. "4625", "sshd"
    severity: Optional[str] = None  # e.g. "warning", "error", "info"
    source_ip: Optional[str] = None
    destination_ip: Optional[str] = None
    username: Optional[str] = None
    hostname: Optional[str] = None
    message: Optional[str] = None
    raw_event: dict[str, Any] = field(default_factory=dict)  # original record
    source_file: Optional[str] = None
    parser_name: Optional[str] = None
    parser_version: Optional[str] = None
    record_offset: Optional[int] = None  # byte offset in source file
    line_number: Optional[int] = None  # line number in source file
    source_specific: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "timestamp": self.timestamp,
            "platform": self.platform,
            "source": self.source,
            "event_type": self.event_type,
            "event_id": self.event_id,
            "severity": self.severity,
            "source_ip": self.source_ip,
            "destination_ip": self.destination_ip,
            "username": self.username,
            "hostname": self.hostname,
            "message": self.message,
            "raw_event": self.raw_event,
            "source_file": self.source_file,
            "parser_name": self.parser_name,
            "parser_version": self.parser_version,
            "record_offset": self.record_offset,
            "line_number": self.line_number,
            "source_specific": self.source_specific,
        }
