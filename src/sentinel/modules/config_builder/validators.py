"""Strict input validation for locally generated firewall configurations.

Rejects unsafe characters and malformed values before they are ever
interpolated into UFW/nftables/firewalld/PowerShell configuration text.
"""

from __future__ import annotations

import ipaddress
import re
from typing import Optional

_ZONE_RE = re.compile(r"^[A-Za-z0-9_.-]{1,32}$")
_PORT_SPEC_RE = re.compile(r"^(\d{1,5})(?::(\d{1,5}))?(?:/(tcp|udp))?$")
_UNSAFE_PS_CHARS = set('"`$;|&<>()\r\n\t\\')


def validate_zone(name: str) -> Optional[str]:
    """Return an error message if ``name`` is not a safe firewalld zone name."""
    if not _ZONE_RE.match(name):
        return "Zone name must be 1-32 characters of letters, digits, '.', '_' or '-'"
    if name in (".", ".."):
        return "Zone name cannot be '.' or '..'"
    return None


def validate_port_spec(value: str) -> Optional[str]:
    """Validate a port specification such as ``22``, ``443/tcp``, ``1000:2000/udp``."""
    m = _PORT_SPEC_RE.match(value.strip())
    if not m:
        return f"Invalid port specification: {value!r} (expected 1-65535[/tcp|udp] or start:end[/tcp|udp])"
    lo = int(m.group(1))
    hi = int(m.group(2)) if m.group(2) else lo
    if not (1 <= lo <= 65535 and 1 <= hi <= 65535) or hi < lo:
        return f"Port out of range or inverted: {value!r}"
    return None


def validate_port_token(value: str, *, allow_any: bool = False) -> Optional[str]:
    """Validate a Windows Firewall port token (``any`` or a single port/range)."""
    token = value.strip().lower()
    if allow_any and token == "any":
        return None
    err = validate_port_spec(token)
    if err:
        return err
    if "/" in token:
        return "Windows Firewall port tokens must not include a protocol suffix"
    return None


def validate_powershell_display_name(name: str) -> Optional[str]:
    """Validate a PowerShell double-quoted -DisplayName value."""
    if not name or len(name) > 128:
        return "Rule display name must be 1-128 characters"
    if any(ch in _UNSAFE_PS_CHARS for ch in name) or any(ord(ch) < 32 for ch in name):
        return "Rule display name contains unsafe characters (quotes, '$', '`', ';', '|', '&', etc.)"
    return None


def validate_cidr_or_ip(value: str) -> Optional[str]:
    """Validate an IPv4/IPv6 address or CIDR block; returns error or None."""
    token = value.strip()
    if not token:
        return "Address/CIDR cannot be empty"
    try:
        ipaddress.ip_network(token, strict=False)
    except ValueError:
        return f"Invalid IP address or CIDR block: {value!r}"
    return None
