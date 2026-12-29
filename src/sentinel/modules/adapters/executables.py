"""Executable detection helpers for SENTINEL tool adapters.

Provides cross-platform detection of installed CLI tools and version
extraction.  Never assumes a particular package manager or install path.
"""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path
from typing import Optional


def find_executable(name: str) -> Optional[str]:
    """Return the full path to an installed executable, or None.

    Uses :func:`shutil.which` which respects the platform's PATH and
    executable extensions (e.g. ``.exe`` on Windows).
    """
    path = shutil.which(name)
    return path


def get_tool_version(argv: list[str], timeout: float = 2.0) -> Optional[str]:
    """Run ``argv`` (typically ``[tool, "--version"]``) and return the
    version string from stdout, or None if it cannot be determined.

    Uses a short timeout to keep optional-tool detection low-resource and
    avoid blocking the GUI thread on a misbehaving executable.
    """
    try:
        result = subprocess.run(
            argv,
            capture_output=True,
            text=True,
            timeout=timeout,
        )
        output = (result.stdout or "").strip()
        if output:
            # Return the first non-empty line as the version.
            for line in output.splitlines():
                line = line.strip()
                if line:
                    return line
        return None
    except (subprocess.TimeoutExpired, OSError, FileNotFoundError):
        return None


def is_tool_available(name: str) -> bool:
    """Return True if the named executable is available on PATH."""
    return find_executable(name) is not None

