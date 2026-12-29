"""Base parser class and shared parsing utilities for SENTINEL log parsers."""

from __future__ import annotations

import gzip
import ipaddress
import re
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Optional, TextIO


def open_log(file_path: Path) -> TextIO:
    """Open a text log, whether or not it is gzip-compressed."""
    opener = gzip.open if file_path.suffix.lower() == ".gz" else open
    return opener(file_path, "rt", encoding="utf-8", errors="replace")  # type: ignore[return-value]


def _recent_year(value: str) -> Optional[datetime]:
    """Date a syslog time, which has no year, in the latest year that is not in the future."""
    now = datetime.now(timezone.utc)
    for year in range(now.year, now.year - 5, -1):  # 29 February needs a leap year
        try:
            when = datetime.strptime(f"{year} {value}", "%Y %b %d %H:%M:%S").replace(tzinfo=timezone.utc)
        except ValueError:
            continue
        if when <= now + timedelta(days=1):
            return when
    return None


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
    value = re.sub(r"(:\d{2})\.\d+", r"\1", value)  # fractions of a second are not needed
    # Try common ISO 8601 forms.
    for fmt in (
        "%Y-%m-%dT%H:%M:%S%z",
        "%Y-%m-%dT%H:%M:%SZ",
        "%Y-%m-%dT%H:%M:%S",
        "%Y-%m-%d %H:%M:%S%z",
        "%Y-%m-%d %H:%M:%S",
    ):
        try:
            dt = datetime.strptime(value, fmt)
        except ValueError:
            continue
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.isoformat()
    if when := _recent_year(value):
        return when.isoformat()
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


_IP_RE = re.compile(r"(?<![\w.:])(?:(?:\d{1,3}\.){3}\d{1,3}(?![\w.]*\.\d)|[0-9a-fA-F:]*:[0-9a-fA-F:]*:[0-9a-fA-F:.]*)(?![\w])")


def extract_ips(text: Optional[str]) -> list[str]:
    """Return the IPv4 and IPv6 addresses in ``text``, each once, in order."""
    found: dict[str, None] = {}
    for match in _IP_RE.findall(text or ""):
        candidate = match.rstrip(".:") if not match.endswith("::") else match
        try:
            ipaddress.ip_address(candidate)  # clock times and MAC addresses look similar
        except ValueError:
            continue
        found[candidate] = None
    return list(found)

