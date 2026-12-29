"""Offline threat-intelligence matching and optional enrichment for SENTINEL.

All local matching runs against SQLite tables without network access.  The
optional VirusTotal enrichment adapter is strictly opt-in and requires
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
