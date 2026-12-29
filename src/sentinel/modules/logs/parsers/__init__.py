"""Base parser class and shared parsing utilities for SENTINEL log parsers."""

from __future__ import annotations

from abc import abstractmethod
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from sentinel.core.parser_registry import BaseParser as _BaseParser, ParseResult
from sentinel.models.event import NormalizedEvent


def parse_timestamp(value: Optional[str]) -> Optional[str]:
    """Parse a timestamp string into ISO 8601 (UTC) form.

    Returns None if the value cannot be parsed.  Ambiguous/unparseable
    timestamps are preserved as-is in ``raw_event`` rather than fabricated.
    """
    if not value:
        return None
    value = value.strip()
    if not value:
        return None
    # Try common ISO 8601 forms.
    for fmt in (
        "%Y-%m-%dT%H:%M:%S%z",
        "%Y-%m-%dT%H:%M:%SZ",
        "%Y-%m-%dT%H:%M:%S",
        "%Y-%m-%d %H:%M:%S",
    ):
        try:
            dt = datetime.strptime(value, fmt)
        except ValueError:
            continue
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.isoformat()
    # Syslog RFC 3164 omits the year; supply an explicit placeholder year
    # (1900) to avoid Python 3.14+/3.15 deprecation warnings without fabricating
    # the current year.
    try:
        dt = datetime.strptime(f"1900 {value}", "%Y %b %d %H:%M:%S")
        return dt.replace(tzinfo=timezone.utc).isoformat()
    except ValueError:
        pass
    # Fallback: return as-is so it can be inspected in raw_event.
    return value


_ISO_RE = re.compile(r"\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?")
_ACCESS_RE = re.compile(r"\[(\d{2}/\w{3}/\d{4}:\d{2}:\d{2}:\d{2} [+-]\d{4})\]")
_SYSLOG_RE = re.compile(r"^(?:<\d+>)?(\w{3}\s+\d{1,2} \d{2}:\d{2}:\d{2})\b")


def find_timestamp(line: str) -> Optional[str]:
    """Find an ISO, web-server, or syslog timestamp in a line of text."""
    head = line[:300]
    if match := _ACCESS_RE.search(head):
        try:
            return datetime.strptime(match.group(1), "%d/%b/%Y:%H:%M:%S %z").isoformat()
        except ValueError:
            return None
    if match := _ISO_RE.search(head):
        return parse_timestamp(re.sub(r"\.\d+", "", match.group()))
    if match := _SYSLOG_RE.match(head):
        return parse_timestamp(match.group(1))
    return None


def extract_ips(text: Optional[str]) -> list[str]:
    """Extract IPv4/IPv6 addresses from text (naive, best-effort)."""
    if not text:
        return []
    import re

    ipv4 = r"\b(?:\d{1,3}\.){3}\d{1,3}\b"
    ipv6 = r"\b(?:[0-9a-fA-F]{1,4}:){2,7}[0-9a-fA-F]{1,4}\b"
    found = re.findall(ipv4, text) + re.findall(ipv6, text)
    # De-duplicate while preserving order.
    seen: set[str] = set()
    result: list[str] = []
    for ip in found:
        if ip not in seen:
            seen.add(ip)
            result.append(ip)
    return result

