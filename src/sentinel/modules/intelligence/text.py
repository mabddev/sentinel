"""Finds addresses, domains, and hashes in pasted text."""

from __future__ import annotations

import re

from sentinel.modules.hashes.identification import identify_hash
from sentinel.modules.network.extraction import extract_domains, extract_ips, is_private_ip

_HASH_RE = re.compile(
    r"\$[0-9a-z]+\$[^\s\"',;]+"  # bcrypt, Argon2, and other password hashes
    r"|\*[0-9A-F]{40}(?![0-9A-Za-z])"  # MySQL
    r"|(?<![0-9A-Za-z])[0-9A-Fa-f]{16}:[0-9A-Fa-f]{16}(?![0-9A-Za-z])"  # LANMAN
    r"|(?<![0-9A-Za-z])[0-9A-Fa-f]{32,128}(?![0-9A-Za-z])"
)
_HEX_LENGTHS = {32, 40, 56, 64, 96, 128}


def _likely_formats(value: str) -> str:
    found = identify_hash(value)
    if found is None:
        return ""
    names = [n for n in found.candidates if n != "Cisco Type 7"] or found.candidates  # any even hex text looks like type 7
    return f"Could be {', '.join(names)}" if len(names) > 1 else f"Probably {names[0]}"


def find_indicators(text: str) -> list[tuple[str, str, str]]:
    """Return (kind, value, note) for everything worth looking up, without repeats."""
    found = [("Address", ip, "Private or reserved" if is_private_ip(ip) else "Public") for ip in extract_ips(text)]
    found += [("Domain", domain, "") for domain in extract_domains(text)]
    hashes = []
    for value in _HASH_RE.findall(text):
        if re.fullmatch(r"[0-9A-Fa-f]+", value) and len(value) not in _HEX_LENGTHS:
            continue
        hashes.append(value)
    # A line with a single word may be a short or unusual hash.
    known = {value for _kind, value, _note in found} | set(hashes)
    for line in text.splitlines():
        word = line.strip()
        if word and not re.search(r"[\s/@]", word) and word.lower() not in known and word not in known and _likely_formats(word):
            hashes.append(word)
    found += [("Hash", value, _likely_formats(value) or "Unknown format") for value in dict.fromkeys(hashes)]
    return found
