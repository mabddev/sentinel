"""Dashboard placeholder for SENTINEL.

A read-only overview shown when the application starts or when no
investigation is active.  Displays application status, version, and quick
links to the main functional areas.
"""

from __future__ import annotations

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QLabel,
    QVBoxLayout,
    QWidget,
)

from sentinel import __version__


class Dashboard(QWidget):
    """Simple dashboard placeholder.

    Shows the application name/version and a list of available navigation
    targets.  Intentionally lightweight: no charts, no polling, no animations.
    """

    def __init__(self, parent=None):
        super().__init__(parent)
        self._setup_ui()

    def _setup_ui(self) -> None:
        layout = QVBoxLayout(self)
        layout.setAlignment(Qt.AlignTop | Qt.AlignHCenter)
        layout.setSpacing(16)

        title = QLabel("SENTINEL")
        title.setStyleSheet("font-size: 32px; font-weight: bold;")
        title.setAlignment(Qt.AlignHCenter)

        subtitle = QLabel(
            "Offline-first cybersecurity analysis, investigation, and "
            "configuration platform."
        )
        subtitle.setWordWrap(True)
        subtitle.setAlignment(Qt.AlignHCenter)
        subtitle.setStyleSheet("font-size: 14px; color: #666;")

        version = QLabel(f"Version {__version__}")
        version.setAlignment(Qt.AlignHCenter)
        version.setStyleSheet("font-size: 12px; color: #888;")

        status = QLabel("Status: ready (offline-first, no system changes)")
        status.setAlignment(Qt.AlignHCenter)
        status.setStyleSheet("font-size: 12px; color: #4caf50; font-weight: bold;")

        layout.addStretch(1)
        layout.addWidget(title)
        layout.addWidget(subtitle)
        layout.addSpacing(24)
        layout.addWidget(version)
        layout.addWidget(status)
        layout.addStretch(1)
