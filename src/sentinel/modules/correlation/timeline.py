"""Investigation timeline for SENTINEL.

Builds a chronological timeline from events and findings across all
analysis modules.  Events are sorted by timestamp with source references
preserved for auditability.

Per project specification section 20 (Milestone 6).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Optional

from sentinel.core.logging import get_logger
from sentinel.models.event import NormalizedEvent
from sentinel.models.finding import Finding

log = get_logger(__name__)


@dataclass
class TimelineEntry:
    """A single entry in the investigation timeline."""

    timestamp: str
    type: str  # "event" | "finding" | "correlation"
    title: str
    description: str
    source: str  # program or module name
    reference_id: Optional[str] = None  # event id, finding id, or cluster id
    platform: Optional[str] = None
    severity: Optional[str] = None
    related_ids: list[str] = field(default_factory=list)


class InvestigationTimeline:
    """Builds a chronological timeline from events and findings."""

    def __init__(self):
        self._entries: list[TimelineEntry] = []

    def add_event(self, event: NormalizedEvent) -> None:
        """Add a normalized event to the timeline."""
        if not event.timestamp:
            # Events without timestamps go at the end.
            self._entries.append(
                TimelineEntry(
                    timestamp="",
                    type="event",
                    title=event.event_type or "Unknown event",
                    description=event.message or "",
                    source=event.source or event.parser_name or "unknown",
                    reference_id=None,
                    platform=event.platform,
                    severity=event.severity,
                    related_ids=[],
                )
            )
        else:
            self._entries.append(
                TimelineEntry(
                    timestamp=event.timestamp,
                    type="event",
                    title=" ".join(filter(None, (event.event_type or "Event", event.event_id))),
                    description=event.message or "",
                    source=event.source or event.parser_name or "unknown",
                    reference_id=f"event:{event.source_file}:{event.line_number or 0}",
                    platform=event.platform,
                    severity=event.severity,
                    related_ids=[],
                )
            )

    def add_finding(self, finding: Finding) -> None:
        """Add a finding to the timeline."""
        timestamp = finding.timestamp or ""
        self._entries.append(
            TimelineEntry(
                timestamp=timestamp,
                type="finding",
                title=finding.title,
                description=finding.explanation,
                source=finding.detection_rule or "detection",
                reference_id=finding.finding_id,
                severity=finding.severity,
                related_ids=list(finding.related_event_ids),
            )
        )

    def add_cluster(self, cluster) -> None:
        """Add a correlation cluster to the timeline."""
        timestamp = cluster.first_seen or ""
        self._entries.append(
            TimelineEntry(
                timestamp=timestamp,
                type="correlation",
                title=cluster.title,
                description=cluster.description,
                source=f"correlation:{cluster.rule_id}",
                reference_id=cluster.cluster_id,
                severity=cluster.severity,
                related_ids=list(cluster.finding_ids),
            )
        )

    def build(self, sort_descending: bool = True) -> list[TimelineEntry]:
        """Return the timeline sorted by timestamp.

        Entries without timestamps are placed at the end (or beginning
        if sort_descending is False).
        """
        with_ts = [e for e in self._entries if e.timestamp]
        without_ts = [e for e in self._entries if not e.timestamp]

        with_ts.sort(key=lambda e: e.timestamp, reverse=sort_descending)

        if sort_descending:
            return with_ts + without_ts
        else:
            return without_ts + with_ts

    def filter_by_severity(self, severity: str) -> list[TimelineEntry]:
        return [e for e in self._entries if e.severity == severity]

    def filter_by_type(self, entry_type: str) -> list[TimelineEntry]:
        return [e for e in self._entries if e.type == entry_type]

    def filter_by_source(self, source: str) -> list[TimelineEntry]:
        return [e for e in self._entries if e.source == source]

    def clear(self) -> None:
        self._entries = []

    def __len__(self) -> int:
        return len(self._entries)

