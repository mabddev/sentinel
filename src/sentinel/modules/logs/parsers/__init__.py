"""Base parser class and shared parsing utilities for SENTINEL log parsers."""

from __future__ import annotations

import bz2
import gzip
import io
import ipaddress
import lzma
import math
import re
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import BinaryIO, Optional, TextIO, Union


# First bytes -> how to open; old logs are often stored compressed
_COMPRESSED = ((b"\x1f\x8b", gzip.open), (b"\xfd7zXZ\x00", lzma.open), (b"BZh", bz2.open))


def open_bytes(file_path: Path) -> BinaryIO:
    """Open a file, unpacking it on the way if it is compressed with gzip, xz, or bzip2."""
    with file_path.open("rb") as f:
        start = f.read(6)
    opener = next((opener for magic, opener in _COMPRESSED if start.startswith(magic)), open)
    return opener(file_path, "rb")  # type: ignore[return-value]


def is_compressed(file_path: Path) -> bool:
    with file_path.open("rb") as f:
        start = f.read(6)
    return any(start.startswith(magic) for magic, _opener in _COMPRESSED)


def open_log(file_path: Path, newline: Optional[str] = None) -> TextIO:
    """Open a text log, also when it is compressed or saved as UTF-16, as Windows programs do."""
    raw = open_bytes(file_path)
    try:
        start = raw.read(3)
        raw.seek(0)
    except BaseException:
        raw.close()
        raise
    encoding = "utf-16" if start.startswith((b"\xff\xfe", b"\xfe\xff")) else "utf-8-sig"
    return io.TextIOWrapper(raw, encoding=encoding, errors="replace", newline=newline)


LATEST = 32e9  # the year 2984; Windows cannot convert much later times


def epoch_timestamp(value: Union[str, int, float, None]) -> Optional[str]:
    """Convert seconds since 1970, or milli-, micro-, or nanoseconds, to ISO 8601."""
    try:
        seconds = float(value)  # type: ignore[arg-type]
        if not math.isfinite(seconds):  # an absurd number, which would never get smaller
            return None
        while seconds > 1e11:
            seconds /= 1000
        return datetime.fromtimestamp(int(seconds), tz=timezone.utc).isoformat() if 0 < seconds < LATEST else None
    except (TypeError, ValueError, OverflowError, OSError):
        return None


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


_PLAIN_ISO_RE = re.compile(r"\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:Z|[+-]\d{2}:\d{2})?")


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
    if re.fullmatch(r"\d{9,10}(?:\.\d+)?|\d{13}|\d{16}|\d{19}", value):
        return epoch_timestamp(value)
    value = re.sub(r"(:\d{2})\.\d+", r"\1", value)  # fractions of a second are not needed
    if _PLAIN_ISO_RE.fullmatch(value):  # by far the most common, and much faster than trying each form
        try:
            when = datetime.fromisoformat(value.replace("Z", "+00:00"))
            return (when if when.tzinfo else when.replace(tzinfo=timezone.utc)).isoformat()
        except ValueError:
            pass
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
_SLASH_RE = re.compile(r"^(\d{4})/(\d{2})/(\d{2}) (\d{2}:\d{2}:\d{2})\b")  # nginx errors
_APACHE_RE = re.compile(r"^\[\w{3} (\w{3} \d{2} \d{2}:\d{2}:\d{2})(?:\.\d+)? (\d{4})\]")  # Apache errors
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
    if match := _SLASH_RE.match(head):
        return parse_timestamp("{}-{}-{} {}".format(*match.groups()))
    if match := _APACHE_RE.match(head):
        try:
            return datetime.strptime(" ".join(match.groups()), "%b %d %H:%M:%S %Y").replace(tzinfo=timezone.utc).isoformat()
        except ValueError:
            return None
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

