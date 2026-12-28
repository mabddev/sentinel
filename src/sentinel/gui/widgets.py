"""Shared lightweight UI widgets for SENTINEL."""

from __future__ import annotations

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QFrame,
    QHBoxLayout,
    QLabel,
    QSizePolicy,
    QVBoxLayout,
    QWidget,
)


class PageHeader(QWidget):
    """Consistent top header with title, plain subtitle, and optional actions."""

    def __init__(self, title: str, subtitle: str = "", parent: QWidget | None = None):
        super().__init__(parent)
        root = QHBoxLayout(self)
        root.setContentsMargins(0, 0, 0, 6)
        root.setSpacing(12)

        text_col = QVBoxLayout()
        text_col.setContentsMargins(0, 0, 0, 0)
        text_col.setSpacing(2)

        self.title_label = QLabel(title)
        self.title_label.setObjectName("pageTitle")
        text_col.addWidget(self.title_label)

        self.subtitle_label = QLabel(subtitle)
        self.subtitle_label.setObjectName("pageSubtitle")
        self.subtitle_label.setWordWrap(True)
        self.subtitle_label.setVisible(bool(subtitle))
        text_col.addWidget(self.subtitle_label)

        root.addLayout(text_col, stretch=1)

        self.actions_layout = QHBoxLayout()
        self.actions_layout.setContentsMargins(0, 0, 0, 0)
        self.actions_layout.setSpacing(8)
        root.addLayout(self.actions_layout)

    def add_action(self, widget: QWidget) -> None:
        """Append an action control on the right side of the header."""
        self.actions_layout.addWidget(widget)


class MetricTile(QFrame):
    """Compact label + value summary tile."""

    def __init__(self, label: str, value: str = "0", parent: QWidget | None = None):
        super().__init__(parent)
        self.setObjectName("metricTile")
        self.setSizePolicy(QSizePolicy.Expanding, QSizePolicy.Fixed)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(12, 10, 12, 10)
        layout.setSpacing(2)

        self.value_label = QLabel(str(value))
        self.value_label.setObjectName("metricValue")
        self.title_label = QLabel(label)
        self.title_label.setObjectName("metricLabel")

        layout.addWidget(self.value_label)
        layout.addWidget(self.title_label)

    def set_value(self, value: object) -> None:
        self.value_label.setText(str(value))


class NoticeBanner(QFrame):
    """Inline informational, warning, ok, or danger notice bar."""

    _PREFIX = {
        "info": "INFO",
        "ok": "READY",
        "warn": "NOTE",
        "danger": "CAUTION",
    }

    def __init__(self, text: str, kind: str = "info", parent: QWidget | None = None):
        super().__init__(parent)
        self.setObjectName("noticeBanner")
        self.setProperty("kind", kind)

        layout = QHBoxLayout(self)
        layout.setContentsMargins(10, 7, 10, 7)
        layout.setSpacing(8)

        prefix = self._PREFIX.get(kind, "INFO")
        self.prefix_label = QLabel(f"[{prefix}]")
        self.prefix_label.setStyleSheet("font-weight: 700; font-size: 11px;")
        self.prefix_label.setAlignment(Qt.AlignTop)

        self.text_label = QLabel(text)
        self.text_label.setWordWrap(True)
        self.text_label.setTextInteractionFlags(Qt.TextSelectableByMouse)

        layout.addWidget(self.prefix_label)
        layout.addWidget(self.text_label, stretch=1)

    def set_notice(self, text: str, kind: str = "info") -> None:
        self.setProperty("kind", kind)
        self.prefix_label.setText(f"[{self._PREFIX.get(kind, 'INFO')}]")
        self.text_label.setText(text)
        self.style().unpolish(self)
        self.style().polish(self)
