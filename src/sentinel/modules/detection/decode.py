"""Finds Base64 in commands and shows what it hides."""

from __future__ import annotations

import base64
import binascii
import re

_BASE64_RE = re.compile(r"(?<![A-Za-z0-9+/=_.\\-])[A-Za-z0-9+/]{16,}={0,2}(?![A-Za-z0-9+/=])")
MAX_RESULTS = 5


def _readable(data: bytes) -> str:
    """Return ``data`` as text if it clearly is text, as PowerShell (UTF-16) or others write it."""
    for encoding in (("utf-16-le", "utf-8") if data[1:8:2].count(0) >= 3 else ("utf-8",)):
        try:
            text = data.decode(encoding).strip("\0")
        except UnicodeDecodeError:
            continue
        if len(text) >= 6 and all(c.isprintable() or c in "\r\n\t" for c in text) and re.search(r"[A-Za-z]{3}", text) and re.search(r"[\s.:/\\(-]", text):
            return text
    return ""


def decoded_parts(text: str, depth: int = 3) -> list[str]:
    """Return the readable text inside every Base64 part, including Base64 inside Base64."""
    found: list[str] = []
    for part in _BASE64_RE.findall(text[:200_000]):
        try:
            clear = _readable(base64.b64decode(part + "=" * (-len(part) % 4), validate=True))
        except (binascii.Error, ValueError):
            continue
        if clear and clear not in found:
            found.append(clear)
            if depth > 1:
                found += [p for p in decoded_parts(clear, depth - 1) if p not in found]
        if len(found) >= MAX_RESULTS:
            break
    return found[:MAX_RESULTS]
