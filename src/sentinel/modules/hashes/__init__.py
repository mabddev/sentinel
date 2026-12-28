"""Hash auditing package for SENTINEL.

Provides hash format identification and authorized local hash-auditing
workflows.  Per project specification section 9 (Hash intelligence):

- Hash identification is probabilistic; length and character set alone
  may not uniquely identify an algorithm
- Supports local, authorized password-audit workflows using user-provided
  hashes and wordlists
- Never claims a hash has been identified or recovered without evidence
- Never extracts credentials from systems without authorization
- Redacts sensitive results in reports by default
"""

from sentinel.modules.hashes.audit import HashAuditWorkflow
from sentinel.modules.hashes.identification import HashIdentification, identify_hash, identify_hashes

__all__ = [
    "HashAuditWorkflow",
    "HashIdentification",
    "identify_hash",
    "identify_hashes",
]
