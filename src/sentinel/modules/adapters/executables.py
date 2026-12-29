"""Executable detection helpers for SENTINEL tool adapters.

Provides cross-platform detection of installed CLI tools and version
extraction.  Never assumes a particular package manager or install path.
"""

from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path
from typing import Optional


_custom_paths: dict[str, str] = {}


def set_custom_paths(paths: dict[str, str]) -> None:
    """Use these files instead of searching PATH, keyed by executable name."""
    _custom_paths.clear()
    _custom_paths.update({name: path for name, path in paths.items() if path})


def find_executable(name: str) -> Optional[str]:
    """Return the full path to an installed executable, or None.

    A path chosen by the user wins.  If that file is missing the tool counts as
    not installed, rather than quietly running a different copy.

    Uses :func:`shutil.which` which respects the platform's PATH and
    executable extensions (e.g. ``.exe`` on Windows).
    """
    return shutil.which(_custom_paths.get(name, name))


def is_batch_wrapper(path: str) -> bool:
    """Return True for Windows ``.bat``/``.cmd`` files.

    Windows runs these through ``cmd.exe``, which re-parses arguments, so
    passing user input to them would break the "no shell interpolation" rule.
    """
    return os.name == "nt" and Path(path).suffix.lower() in {".bat", ".cmd"}


def resolve_command(argv: list[str]) -> list[str]:
    """Return ``argv`` with its executable replaced by the detected full path.

    Launching the same file that was detected avoids Windows' own lookup, which
    also searches the application's directory.
    """
    path = find_executable(argv[0])
    if path is None:
        raise FileNotFoundError(argv[0])
    if is_batch_wrapper(path):
        raise PermissionError(f"{path} is a batch wrapper; its arguments would pass through cmd.exe")
    return [path, *argv[1:]]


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
            stdin=subprocess.DEVNULL,
            text=True,
            encoding="utf-8",
            errors="replace",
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

