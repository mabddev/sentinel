"""Shared validation and parsing helpers for SENTINEL tool adapters."""

from __future__ import annotations

from pathlib import Path
from typing import Optional

MAX_FINDINGS = 2000
MAX_LINE_LENGTH = 500


def validate_existing_file(value: Optional[str], label: str, errors: list[str]) -> None:
    """Append an error unless ``value`` points to an existing regular file."""
    if not value:
        errors.append(f"{label} is required")
    elif not Path(str(value)).is_file():
        errors.append(f"{label} not found: {value}")


def validate_existing_path(value: Optional[str], label: str, errors: list[str]) -> None:
    """Append an error unless ``value`` points to an existing file or directory."""
    if not value:
        errors.append(f"{label} is required")
    elif not Path(str(value)).exists():
        errors.append(f"{label} not found: {value}")


def validate_safe_option(value: Optional[str], label: str, errors: list[str], allowed: str) -> None:
    """Reject control characters and dangerous shell metacharacters in options.

    Arguments are always passed as argv lists (never through a shell), but
    rejecting control/shell metacharacters also avoids confusing tool option
    parsers and unsafe expressions.
    """
    if not value:
        return
    forbidden = set(";&|`$<>\\") | {chr(c) for c in range(32)}
    bad = sorted({c for c in str(value) if c in forbidden})
    if bad:
        errors.append(f"{label} contains unsupported characters: {' '.join(repr(c) for c in bad)}")


def validate_no_option_prefix(value: Optional[str], label: str, errors: list[str]) -> None:
    """Reject values starting with '-' that could be parsed as CLI options."""
    if value and str(value).startswith("-"):
        errors.append(f"{label} must not begin with '-' (option injection)")


def bounded_lines(stdout: str, limit: int = MAX_FINDINGS) -> list[str]:
    """Return at most ``limit`` non-empty trimmed output lines."""
    return [
        line.strip()[:MAX_LINE_LENGTH]
        for line in stdout.splitlines()
        if line.strip()
    ][:limit]
