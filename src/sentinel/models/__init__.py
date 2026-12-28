"""Shared data models package for SENTINEL.

Defines normalized event and finding data contracts used across analysis
modules. See the project specification section 6 for details.
"""

from sentinel.models.evidence import EvidenceRecord
from sentinel.models.event import NormalizedEvent
from sentinel.models.finding import Finding

__all__ = ["EvidenceRecord", "NormalizedEvent", "Finding"]
