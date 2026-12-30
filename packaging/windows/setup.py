"""Builds SENTINEL-<version>-win64.msi, a setup file that needs no Python.

    pip install PySide6-Essentials PyYAML evtx cx_Freeze
    pip install ./reader        (optional: the fast log reader, needs Rust)
    python packaging/windows/setup.py bdist_msi

The program is installed for the current user, without administrator rights.
"""

from __future__ import annotations

import sys
from importlib.util import find_spec
from pathlib import Path

from cx_Freeze import Executable, setup

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))

from sentinel import __version__  # noqa: E402

ICON = ROOT / "src/sentinel/gui/assets/sentinel.ico"
QT_PARTS = {"QtCore", "QtGui", "QtWidgets", "QtPrintSupport"}
UNUSED_QT = [
    f"PySide6.{path.stem}" for path in Path(__import__("PySide6").__file__).parent.glob("Qt*.pyd") if path.stem not in QT_PARTS
]

setup(
    name="SENTINEL",
    version=__version__,
    description="SENTINEL",
    author="SENTINEL Project",
    options={
        "build_exe": {
            "path": [str(ROOT / "src"), *sys.path],
            "packages": ["sentinel", "yaml", "evtx", *(["sentinel_reader"] if find_spec("sentinel_reader") else [])],
            "excludes": ["tkinter", "unittest", "pydoc_data", "test", "setuptools", "pip", "cx_Freeze", *UNUSED_QT],
            "include_files": [(str(ROOT / "LICENSE"), "LICENSE.txt")],
            "include_msvcr": True,
            "optimize": 1,
            "build_exe": str(ROOT / "build/windows"),
        },
        "bdist_msi": {
            "upgrade_code": "{6B7C1C2E-3D0B-4E0E-9B7A-52A1B7C5D9F4}",  # must stay the same, so new versions replace old ones
            "all_users": False,
            "initial_target_dir": r"[LocalAppDataFolder]\Programs\SENTINEL",
            "install_icon": str(ICON),
            "summary_data": {"author": "SENTINEL Project", "comments": "Finds attacks in logs, network traffic, and live systems."},
            "output_name": f"SENTINEL-{__version__}-win64.msi",
            "dist_dir": str(ROOT / "dist"),
            "bdist_dir": str(ROOT / "build/msi"),
        },
    },
    executables=[
        Executable(
            str(ROOT / "src/sentinel/__main__.py"), base="gui", target_name="SENTINEL.exe", icon=str(ICON),
            shortcut_name="SENTINEL", shortcut_dir="ProgramMenuFolder", copyright="MIT License",
        ),
        # The same program for a terminal, where the one above shows no text
        Executable(str(ROOT / "src/sentinel/__main__.py"), base="console", target_name="sentinel-cli.exe", icon=str(ICON), copyright="MIT License"),
    ],
)
