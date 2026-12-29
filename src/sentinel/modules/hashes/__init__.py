"""Recognizes hash formats.  Hashcat and John the Ripper run from the Tool Center."""

from sentinel.modules.hashes.identification import HashIdentification, identify_hash, identify_hashes

__all__ = ["HashIdentification", "identify_hash", "identify_hashes"]
