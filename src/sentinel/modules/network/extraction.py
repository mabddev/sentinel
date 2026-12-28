"""IP / domain extraction utilities for SENTINEL.

Extracts indicators from log events and PCAP conversations.  All functions
are pure (no I/O) and independently testable.
"""

from __future__ import annotations

import ipaddress
import re
from typing import Optional

# Naive IPv4 regex — good enough for extraction from text; validation done
# via ipaddress module.
_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")

# Domain-like token: contains at least one dot and no spaces.
_DOMAIN_RE = re.compile(r"\b(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,}\b")


def normalize_ip(value: Optional[str]) -> Optional[str]:
    """Normalize an IP address string.

    Returns the canonical form if valid, else None.  Invalid or non-IP
    values are never coerced.
    """
    if not value:
        return None
    try:
        return str(ipaddress.ip_address(value.strip()))
    except ValueError:
        return None


def is_private_ip(value: Optional[str]) -> bool:
    """Return True if the IP is in a private / reserved range."""
    ip = normalize_ip(value)
    if ip is None:
        return False
    try:
        return ipaddress.ip_address(ip).is_private
    except ValueError:
        return False


def extract_ips(text: Optional[str]) -> list[str]:
    """Extract candidate IPv4 addresses from text.

    Candidates are validated with :mod:`ipaddress` so malformed strings
    (e.g. ``999.999.999.999``) are excluded.  De-duplicated, order preserved.
    """
    if not text:
        return []
    found = _IPV4_RE.findall(text)
    seen: set[str] = set()
    result: list[str] = []
    for cand in found:
        norm = normalize_ip(cand)
        if norm and norm not in seen:
            seen.add(norm)
            result.append(norm)
    return result


def extract_domains(text: Optional[str]) -> list[str]:
    """Extract candidate domain names from text.

    De-duplicated, order preserved.
    """
    if not text:
        return []
    found = _DOMAIN_RE.findall(text)
    seen: set[str] = set()
    result: list[str] = []
    for dom in found:
        lower = dom.lower()
        if lower not in seen:
            seen.add(lower)
            result.append(lower)
    return result

