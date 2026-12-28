"""Hash format identification for SENTINEL.

Identifies likely hash formats based on length and character set.  Per
project specification section 9:

- Hash identification is probabilistic; length and character set alone
  may not uniquely identify an algorithm
- Show multiple candidates when ambiguous
- Never claim a hash has been identified without evidence
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Optional

# Common hash format patterns: (name, regex, example)
_HASH_PATTERNS = [
    ("MD5", r"^[0-9a-fA-F]{32}$", "5d41402abc4b2a76b9719d911017c592"),
    ("SHA-1", r"^[0-9a-fA-F]{40}$", "aaf4c61ddcc5e8a2dabede0f3b482cd9aea9434d"),
    ("SHA-224", r"^[0-9a-fA-F]{56}$", ""),
    ("SHA-256", r"^[0-9a-fA-F]{64}$", ""),
    ("SHA-384", r"^[0-9a-fA-F]{96}$", ""),
    ("SHA-512", r"^[0-9a-fA-F]{128}$", ""),
    ("MD4", r"^[0-9a-fA-F]{32}$", ""),
    ("NTLM", r"^[0-9a-fA-F]{32}$", ""),
    ("SHA3-256", r"^[0-9a-fA-F]{64}$", ""),
    ("SHA3-512", r"^[0-9a-fA-F]{128}$", ""),
    ("bcrypt", r"^\$2[abxy]\$\d{2}\$[./A-Za-z0-9]{53}$", "$2a$12$..."),
    ("scrypt", r"^\$s0\$", "$s0$..."),
    ("Argon2", r"^\$argon2[di]?\$v=\d+\$m=\d+,t=\d+,p=\d+\$", "$argon2id$v=19$..."),
    ("MySQL 4.1+", r"^\*[0-9A-F]{40}$", "*..."),
    ("Juniper", r"^\$9\$[0-9a-zA-Z./]{0,128}$", ""),
    ("Cisco MD5", r"^\$1\$[0-9a-zA-Z./]{0,128}$", ""),
    ("Cisco SHA-256", r"^\$5\$[0-9a-zA-Z./]{0,128}$", ""),
    ("Cisco SHA-512", r"^\$6\$[0-9a-zA-Z./]{0,128}$", ""),
    ("LANMAN", r"^[0-9a-fA-F]{16}:[0-9a-fA-F]{16}$", ""),
    ("Cisco Type 7", r"^[0-9a-fA-F]{2,128}$", ""),
    ("CRC32", r"^[0-9a-fA-F]{8}$", ""),
]

# Hash types that share the same length/charset pattern and need disambiguation
_AMBIGUOUS_GROUPS = {
    32: ["MD5", "MD4", "NTLM"],
    64: ["SHA-256", "SHA3-256"],
    128: ["SHA-512", "SHA3-512"],
}


@dataclass
class HashIdentification:
    """Result of hash format identification."""

    hash_value: str
    candidates: list[str]  # Ordered by likelihood
    is_ambiguous: bool
    note: str  # Human-readable explanation about probabilistic nature

    def to_dict(self) -> dict:
        return {
            "hash_length": len(self.hash_value),
            "candidates": self.candidates,
            "is_ambiguous": self.is_ambiguous,
            "note": self.note,
        }


def identify_hash(hash_value: Optional[str]) -> Optional[HashIdentification]:
    """Identify likely hash formats for the given hash value.

    Returns None if the value is not a recognizable hash format.

    The result lists multiple candidates when the length/character set
    pattern is ambiguous (e.g. a 32-char hex string could be MD5, MD4,
    or NTLM).
    """
    if not hash_value:
        return None

    h = hash_value.strip()
    if not h:
        return None

    candidates: list[str] = []

    for name, pattern, _example in _HASH_PATTERNS:
        if re.match(pattern, h):
            candidates.append(name)

    if not candidates:
        return None

    # Check for ambiguity.
    is_ambiguous = len(candidates) > 1

    note = (
        "Hash identification is probabilistic: length and character set "
        "alone may not uniquely identify an algorithm.  Multiple candidates "
        "are shown when the pattern is ambiguous."
    )

    return HashIdentification(
        hash_value=h,
        candidates=candidates,
        is_ambiguous=is_ambiguous,
        note=note,
    )


def identify_hashes(hash_values: list[str]) -> dict[str, Optional[HashIdentification]]:
    """Identify multiple hash values.  Returns a mapping of hash -> result."""
    return {h: identify_hash(h) for h in hash_values}

