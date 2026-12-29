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


# Folders that every user can write to, so programs there deserve a second look
ODD_FOLDER = re.compile(
    r"\\temp\\|\\users\\public\\|\\downloads\\|\\desktop\\|\\documents\\|\\perflogs\\|\\\$recycle\.bin\\"
    r"|\\windows\\(?:tasks|debug|fonts|help|tracing)\\|\\users\\[^\\]+\\(?!appdata\\)[^\\]+\\"
    r"|\\appdata\\(?!local\\(?:microsoft|programs|google|slack|package cache)\\)", re.IGNORECASE)
