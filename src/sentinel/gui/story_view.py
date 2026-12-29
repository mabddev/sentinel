"""Draws an attack story as a line of steps, from first to last."""

from __future__ import annotations

from typing import Optional

from PySide6.QtCore import QPointF, QRectF, QSize, Qt, Signal
from PySide6.QtGui import QColor, QFont, QFontMetrics, QPainter
from PySide6.QtWidgets import QToolTip, QWidget

from sentinel.gui.charts import _Colors
from sentinel.gui.widgets import SEVERITY_COLORS
from sentinel.modules.correlation.story import Story, spoken_duration

ROW = 62
_LINE_X = 172


class StoryView(QWidget):
    """One row per step: when, what kind of step, and what was found."""

    step_chosen = Signal(str)  # finding ID

    def __init__(self, parent: Optional[QWidget] = None):
        super().__init__(parent)
        self._story: Optional[Story] = None
        self._current = -1
        self.setMouseTracking(True)
        self.setFocusPolicy(Qt.StrongFocus)

    def set_story(self, story: Optional[Story]) -> None:
        self._story, self._current = story, -1
        self.setMinimumHeight(self.sizeHint().height())
        self.setAccessibleName(story.as_text() if story else "No attack story")
        self.updateGeometry()
        self.update()

    def sizeHint(self) -> QSize:
        return QSize(640, 16 + ROW * (len(self._story.steps) if self._story else 2))

    def _choose(self, index: int) -> None:
        count = len(self._story.steps) if self._story else 0
        self._current = index if 0 <= index < count else -1
        self.setCursor(Qt.PointingHandCursor if self._current >= 0 else Qt.ArrowCursor)
        self.update()

    def mouseMoveEvent(self, event) -> None:
        self._choose(int((event.position().y() - 8) // ROW))
        if self._current >= 0:
            finding = self._story.steps[self._current].finding
            QToolTip.showText(event.globalPosition().toPoint(), f"{finding.title}\n{finding.explanation}\nClick for details", self)

    def leaveEvent(self, _event) -> None:
        self._choose(-1)

    def mousePressEvent(self, _event) -> None:
        if self._story and self._current >= 0:
            self.step_chosen.emit(self._story.steps[self._current].finding.finding_id)

    def keyPressEvent(self, event) -> None:
        if self._story and event.key() in (Qt.Key_Down, Qt.Key_Up):
            self._choose((self._current + (1 if event.key() == Qt.Key_Down else -1)) % len(self._story.steps))
        elif self._story and event.key() in (Qt.Key_Return, Qt.Key_Enter) and self._current >= 0:
            self.step_chosen.emit(self._story.steps[self._current].finding.finding_id)
        else:
            super().keyPressEvent(event)

    def paintEvent(self, _event) -> None:
        painter = QPainter(self)
        painter.setRenderHint(QPainter.Antialiasing)
        colors = _Colors(self)
        if self._story is None:
            painter.setPen(colors.muted)
            painter.drawText(self.rect().adjusted(20, 20, -20, -20), Qt.AlignHCenter | Qt.AlignTop | Qt.TextWordWrap,
                             "No connected findings yet. Open logs or captures; related findings appear here as one story.")
            return
        steps = self._story.steps
        bold = QFont(self.font())
        bold.setBold(True)
        small = QFontMetrics(self.font())
        painter.setPen(colors.axis)
        painter.drawLine(QPointF(_LINE_X, 8 + ROW / 2), QPointF(_LINE_X, 8 + ROW * (len(steps) - 0.5)))
        text_left = _LINE_X + 24
        width = max(60, self.width() - text_left - 12)
        for i, step in enumerate(steps):
            top = 8 + i * ROW
            if i == self._current:
                painter.fillRect(QRectF(0, top, self.width(), ROW), colors.grid)
            painter.setFont(self.font())
            painter.setPen(colors.text)
            painter.drawText(QRectF(8, top + 11, _LINE_X - 30, 18), Qt.AlignRight, f"{step.time:%Y-%m-%d %H:%M:%S}")
            if i:
                gap = spoken_duration(step.time - steps[i - 1].time)
                painter.setPen(colors.muted)
                painter.drawText(QRectF(8, top + 30, _LINE_X - 30, 18), Qt.AlignRight, f"{gap} later")
            painter.setPen(Qt.NoPen)
            painter.setBrush(self.palette().window().color())  # a gap between the dot and the line
            painter.drawEllipse(QPointF(_LINE_X, top + ROW / 2), 9, 9)
            painter.setBrush(QColor(SEVERITY_COLORS.get(step.finding.severity, SEVERITY_COLORS["info"])))
            painter.drawEllipse(QPointF(_LINE_X, top + ROW / 2), 7, 7)
            painter.setFont(bold)
            painter.setPen(colors.text)
            painter.drawText(QRectF(text_left, top + 11, width, 18), Qt.AlignLeft,
                             QFontMetrics(bold).elidedText(step.finding.title, Qt.ElideRight, int(width)))
            painter.setFont(self.font())
            painter.setPen(colors.muted)
            note = f"{step.label} · {step.finding.severity} · {step.finding.explanation}"
            painter.drawText(QRectF(text_left, top + 30, width, 18), Qt.AlignLeft, small.elidedText(note, Qt.ElideRight, int(width)))
