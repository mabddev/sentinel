"""Threat lists, online lookups, and matching for SENTINEL.

Lists are downloaded from public sources and matched in SQLite.  The optional
VirusTotal enrichment adapter is strictly opt-in and requires
explicit consent and an API key supplied via an environment variable.
"""

from sentinel.modules.intelligence.service import (
    IntelligenceService,
    MatchSummary,
    guess_indicator_type,
)
from sentinel.modules.intelligence.virustotal import (
    EnrichmentResult,
    VirusTotalAdapter,
    classify_indicator,
)

__all__ = [
    "IntelligenceService",
    "MatchSummary",
    "guess_indicator_type",
    "EnrichmentResult",
    "VirusTotalAdapter",
    "classify_indicator",
]
