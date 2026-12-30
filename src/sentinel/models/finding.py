"""Finding data contract.

A finding represents a detection result traceable to its source evidence.
Severity and confidence are separate fields; observed data is distinguished
from inferred interpretation.

See project specification section 6.2.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Optional


@dataclass
class Finding:
    """A detection finding linked to source evidence."""

    finding_id: str  # stable identifier (UUID)
    category: str  # e.g. "authentication_failure", "tor_exit_match"
    severity: str  # e.g. "info", "warning", "error", "critical"
    confidence: str  # e.g. "low", "medium", "high" (separate from severity)
    title: str
    explanation: str
    observed_data: dict[str, Any] = field(default_factory=dict)  # raw observed facts
    interpretation: Optional[str] = None  # inferred interpretation, clearly marked
    related_event_ids: list[str] = field(default_factory=list)
    related_evidence_ids: list[str] = field(default_factory=list)
    source_file: Optional[str] = None
    record_reference: Optional[str] = None
    detection_rule: Optional[str] = None
    rule_version: Optional[str] = None
    timestamp: Optional[str] = None
    status: str = "new"  # new | reviewed | dismissed | confirmed
    note: str = ""  # the analyst's own words
    source_ip: Optional[str] = None
    username: Optional[str] = None
    hostname: Optional[str] = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "finding_id": self.finding_id,
            "category": self.category,
            "severity": self.severity,
            "confidence": self.confidence,
            "title": self.title,
            "explanation": self.explanation,
            "observed_data": self.observed_data,
            "interpretation": self.interpretation,
            "related_event_ids": self.related_event_ids,
            "related_evidence_ids": self.related_evidence_ids,
            "source_file": self.source_file,
            "record_reference": self.record_reference,
            "detection_rule": self.detection_rule,
            "rule_version": self.rule_version,
            "timestamp": self.timestamp,
            "status": self.status,
            "note": self.note,
            "source_ip": self.source_ip,
            "username": self.username,
            "hostname": self.hostname,
        }
