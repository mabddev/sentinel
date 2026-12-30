"""Helpers shared by the rules for Windows events."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Optional


@dataclass
class Match:
    """What one event shows."""

    rule_id: str
    severity: str
    title: str
    explanation: str
    technique: Optional[tuple[str, str]] = None
    observed: dict[str, Any] = field(default_factory=dict)


def name_of(path: str) -> str:
    """Return the file name of a Windows path in lower case."""
    return re.split(r"[\\/]", path.strip().strip('"'))[-1].lower()


def number(value: object) -> int:
    """Read a decimal or 0x number; anything else is 0."""
    try:
        return int(str(value), 0)
    except ValueError:
        return 0


def registry_path(key: str, value_name: str) -> str:
    """Return the name of a registry value as Sysmon writes it, from how the Security log does."""
    key = re.sub(r"^\\registry\\(machine|user)(?=\\|$)", lambda m: "HKLM" if m[1].lower() == "machine" else "HKU", key, flags=re.IGNORECASE)
    return f"{key}\\{value_name}"


def registry_value(value: str, kind: str) -> str:
    """Return a new registry value as Sysmon writes it.  The Security log gives plain numbers."""
    if kind in ("", "%%1876") and re.fullmatch(r"[0-9]{1,10}", value):
        return f"DWORD (0x{int(value):08x})"
    return value


_RANKS = ("info", "low", "medium", "high", "critical")


def stronger(first: Optional[Match], second: Optional[Match]) -> Optional[Match]:
    """Return the more severe of two matches, or the first one."""
    if first is None or second is None:
        return first or second
    return second if _RANKS.index(second.severity) > _RANKS.index(first.severity) else first


# Folders that every user can write to, so programs there deserve a second look
ODD_FOLDER = re.compile(
    r"\\temp\\|\\users\\public\\|\\downloads\\|\\desktop\\|\\documents\\|\\perflogs\\|\\\$recycle\.bin\\"
    r"|\\windows\\(?:tasks|debug|fonts|help|tracing)\\|\\users\\[^\\]+\\(?!appdata\\)[^\\]+\\"
    r"|\\appdata\\(?!local\\(?:microsoft|programs|google|slack|package cache)\\)", re.IGNORECASE)
