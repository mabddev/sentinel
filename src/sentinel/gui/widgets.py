"""Shared lightweight UI widgets for SENTINEL."""

from __future__ import annotations

from typing import Callable, Optional

from PySide6.QtCore import Qt
from PySide6.QtGui import QColor
from PySide6.QtWidgets import (
    QFrame,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QPushButton,
    QSizePolicy,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)


# Readable on both light and dark table backgrounds; the word is always shown too.
SEVERITY_COLORS = {"critical": "#E11D48", "high": "#EA580C", "medium": "#B7791F", "low": "#3B82F6", "info": "#7C8798"}


def make_table(headers: list[str], *, stretch: int) -> QTableWidget:
    """Return a read-only, row-selecting table whose ``stretch`` column fills the width."""
    table = QTableWidget(0, len(headers))
    table.setHorizontalHeaderLabels(headers)
    table.verticalHeader().setVisible(False)
    table.setEditTriggers(QTableWidget.NoEditTriggers)
    table.setSelectionBehavior(QTableWidget.SelectRows)
    table.setSelectionMode(QTableWidget.SingleSelection)
    table.setAlternatingRowColors(True)
    header = table.horizontalHeader()
    header.setStretchLastSection(False)
    header.setSectionResizeMode(QHeaderView.ResizeToContents)
    header.setSectionResizeMode(stretch, QHeaderView.Stretch)
    return table


def severity_item(severity: object) -> QTableWidgetItem:
    """Return a table cell with a severity name in its color."""
    level = str(severity or "info").lower()
    item = QTableWidgetItem(level.capitalize())
    font = item.font()
    font.setBold(True)
    item.setFont(font)
    item.setForeground(QColor(SEVERITY_COLORS.get(level, SEVERITY_COLORS["info"])))
    return item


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
        "ok": "DONE",
        "warn": "NOTE",
        "danger": "PROBLEM",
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

        self.action_btn = QPushButton()  # an optional next step
        self.action_btn.hide()
        self.action_btn.clicked.connect(lambda: self._action and self._action())
        self._action: Optional[Callable[[], object]] = None

        layout.addWidget(self.prefix_label)
        layout.addWidget(self.text_label, stretch=1)
        layout.addWidget(self.action_btn)

    def text(self) -> str:
        return self.text_label.text()

    def set_notice(self, text: str, kind: str = "info", action: Optional[tuple[str, Callable[[], object]]] = None) -> None:
        """Show a message, optionally with a button for the next step."""
        self._action = action[1] if action else None
        self.action_btn.setText(action[0] if action else "")
        self.action_btn.setVisible(action is not None)
        self.setProperty("kind", kind)
        self.prefix_label.setText(f"[{self._PREFIX.get(kind, 'INFO')}]")
        self.text_label.setText(text)
        if self.parent() is not None:
            self.show()  # a page may have hidden it
        self.style().unpolish(self)
        self.style().polish(self)
