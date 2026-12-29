"""API keys for the running session.

A key typed into the app is kept only in this module's memory.  It is never
written to disk, and it is not placed in ``os.environ``, because external
tools started by the Tool Center would inherit it.
"""

from __future__ import annotations

import os
from typing import Optional

_keys: dict[str, str] = {}


def set_key(name: str, value: str) -> None:
    """Remember ``value`` until the app closes; an empty value forgets it."""
    value = value.strip()
    if value:
        _keys[name] = value
    else:
        _keys.pop(name, None)


def get_key(name: Optional[str]) -> Optional[str]:
    """Return the session key, or the environment variable of the same name."""
    if not name:
        return None
    return _keys.get(name) or os.environ.get(name) or None
