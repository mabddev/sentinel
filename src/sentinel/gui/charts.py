"""Small charts drawn with Qt, so no chart library is needed."""

from __future__ import annotations

import json
import math
from datetime import datetime, timedelta, timezone
from typing import Iterable, Optional

from PySide6.QtCore import QEvent, QPointF, QRectF, QSize, Qt, Signal
from PySide6.QtGui import QColor, QFontMetrics, QPainter, QPainterPath
from PySide6.QtWidgets import QSizePolicy, QToolTip, QWidget

BAR_THICKNESS = 24
_UNITS = (  # length in seconds, date format of the labels
    (60, "%H:%M"), (600, "%H:%M"), (3600, "%H:%M"), (6 * 3600, "%d %b %H:%M"), (86400, "%d %b"), (7 * 86400, "%d %b"),
    (30 * 86400, "%b %Y"), (90 * 86400, "%b %Y"), (365 * 86400, "%Y"), (5 * 365 * 86400, "%Y"),
)
MAX_BUCKETS = 24


class _Colors:
    """Chart colors for the light or dark look of ``widget``."""

    def __init__(self, widget: QWidget):
        dark = widget.palette().window().color().lightness() < 128
        self.series = QColor("#338ced" if dark else "#257de0")
        self.hover = QColor("#6aabf1" if dark else "#1b64be")
        self.text = QColor("#E6EAF0" if dark else "#18202B")
        self.muted = QColor("#8E99AB" if dark else "#5A6577")
        self.grid = QColor("#2A3240" if dark else "#E7E7E7")
        self.axis = QColor("#474F5E" if dark else "#C2C2C2")


class _Chart(QWidget):
    """Shared hover, click, and keyboard behavior."""

    activated = Signal(str)  # key of the bar that was chosen

    def __init__(self, empty_text: str, parent: Optional[QWidget] = None):
        super().__init__(parent)
        self._empty_text = empty_text
        self._bars: list[tuple[str, str, int, str]] = []  # (key, label, value, tooltip)
        self._current = -1
        self.setMouseTracking(True)
        self.setFocusPolicy(Qt.StrongFocus)
        self.setSizePolicy(QSizePolicy.Expanding, QSizePolicy.Fixed)

    def values(self) -> list[tuple[str, int]]:
        """Return the labels and values shown."""
        return [(label, value) for _key, label, value, _tip in self._bars]

    def _set(self, bars: list[tuple[str, str, int, str]]) -> None:
        self._bars, self._current = bars, -1
        self.setAccessibleName("; ".join(f"{label}: {value}" for _k, label, value, _t in bars) or self._empty_text)
        self.updateGeometry()
        self.update()

    def _slot(self, index: int) -> QRectF:
        """Return the area that belongs to a bar, larger than the bar itself."""
        raise NotImplementedError

    def _select(self, index: int, where) -> None:
        if index != self._current:
            self._current = index
            self.setCursor(Qt.PointingHandCursor if index >= 0 else Qt.ArrowCursor)
            self.update()
        QToolTip.showText(where, self._bars[index][3], self) if index >= 0 else QToolTip.hideText()

    def mouseMoveEvent(self, event) -> None:
        point = event.position()
        self._select(next((i for i in range(len(self._bars)) if self._slot(i).contains(point)), -1), event.globalPosition().toPoint())

    def leaveEvent(self, event: QEvent) -> None:
        self._current = -1
        self.update()

    def mousePressEvent(self, event) -> None:
        if self._current >= 0:
            self.activated.emit(self._bars[self._current][0])

    def keyPressEvent(self, event) -> None:
        step = {Qt.Key_Right: 1, Qt.Key_Down: 1, Qt.Key_Left: -1, Qt.Key_Up: -1}.get(event.key())
        if step and self._bars:
            index = (self._current + step) % len(self._bars)
            self._select(index, self.mapToGlobal(self._slot(index).center().toPoint()))
        elif event.key() in (Qt.Key_Return, Qt.Key_Enter) and self._current >= 0:
            self.activated.emit(self._bars[self._current][0])
        else:
            super().keyPressEvent(event)

    def paintEvent(self, _event) -> None:
        painter = QPainter(self)
        painter.setRenderHint(QPainter.Antialiasing)
        colors = _Colors(self)
        if self._bars:
            self._paint(painter, colors)
        else:
            painter.setPen(colors.muted)
            painter.drawText(self.rect(), Qt.AlignCenter | Qt.TextWordWrap, self._empty_text)

    def _paint(self, painter: QPainter, colors: _Colors) -> None:
        raise NotImplementedError


def _rounded_end(rect: QRectF, up: bool) -> QPainterPath:
    """Return a bar that is round at its end and square at the baseline."""
    radius = min(4.0, rect.height() if up else rect.width(), (rect.width() if up else rect.height()) / 2)
    path = QPainterPath()
    path.setFillRule(Qt.WindingFill)
    path.addRoundedRect(rect, radius, radius)
    path.addRect(QRectF(rect.left(), rect.bottom() - radius, rect.width(), radius) if up else QRectF(rect.left(), rect.top(), radius, rect.height()))
    return path.simplified()


class TimeChart(_Chart):
    """Columns that count findings per period."""

    def sizeHint(self) -> QSize:
        return QSize(420, 170)

    def set_findings(self, findings: Iterable[tuple[str, str]]) -> None:
        """Show ``(timestamp, severity)`` pairs."""
        times = []
        for stamp, severity in findings:
            try:
                when = datetime.fromisoformat((stamp or "").replace("Z", "+00:00"))
            except ValueError:
                continue
            times.append(((when if when.tzinfo else when.replace(tzinfo=timezone.utc)).timestamp(), severity))
        if not times:
            self._set([])
            return
        first, last = min(t for t, _ in times), max(t for t, _ in times)
        unit, style = next((u for u in _UNITS if last // u[0] - first // u[0] < MAX_BUCKETS), _UNITS[-1])
        start = int(first // unit)
        counts: list[dict[str, int]] = [{} for _ in range(int(last // unit) - start + 1)]
        for when, severity in times:
            bucket = counts[int(when // unit) - start]
            bucket[severity] = bucket.get(severity, 0) + 1
        bars = []
        for i, bucket in enumerate(counts):
            begin = datetime(1970, 1, 1, tzinfo=timezone.utc) + timedelta(seconds=(start + i) * unit)
            total = sum(bucket.values())
            detail = ", ".join(f"{bucket[s]} {s}" for s in ("critical", "high", "medium", "low", "info") if bucket.get(s))
            bars.append((begin.isoformat(), begin.strftime(style), total, f"{total} finding(s)\n{detail or 'none'}\nfrom {begin:%Y-%m-%d %H:%M} UTC"))
        self._set(bars)

    def _plot(self) -> QRectF:
        return QRectF(34, 16, max(10, self.width() - 40), max(10, self.height() - 40))

    def _slot(self, index: int) -> QRectF:
        plot = self._plot()
        width = plot.width() / len(self._bars)
        return QRectF(plot.left() + index * width, plot.top(), width, plot.height())

    def _paint(self, painter: QPainter, colors: _Colors) -> None:
        plot, metrics = self._plot(), QFontMetrics(self.font())
        highest = max(value for *_x, value, _t in self._bars)
        step = _round_step(highest)
        top = math.ceil(highest / step) * step
        for tick in range(0, top + 1, step):
            y = plot.bottom() - plot.height() * tick / top
            painter.setPen(colors.axis if tick == 0 else colors.grid)
            painter.drawLine(QPointF(plot.left(), y), QPointF(plot.right(), y))
            painter.setPen(colors.muted)
            painter.drawText(QRectF(0, y - 8, plot.left() - 6, 16), Qt.AlignRight | Qt.AlignVCenter, f"{tick:,}")
        for i, (_key, _label, value, _tip) in enumerate(self._bars):
            slot = self._slot(i)
            thick = max(1.0, min(BAR_THICKNESS, slot.width() - 2))
            height = plot.height() * value / top
            if value:
                bar = QRectF(slot.center().x() - thick / 2, plot.bottom() - height, thick, height)
                painter.fillPath(_rounded_end(bar, True), colors.hover if i == self._current else colors.series)
        # Label as many periods as fit without touching each other.
        widest = max(metrics.horizontalAdvance(label) for _k, label, _v, _t in self._bars) + 14
        every = max(1, math.ceil(widest / (plot.width() / len(self._bars))))
        painter.setPen(colors.muted)
        for i in range(0, len(self._bars), every):
            center = self._slot(i).center().x()
            left = min(max(0.0, center - widest / 2), self.width() - widest)
            painter.drawText(QRectF(left, plot.bottom() + 5, widest, 18), Qt.AlignCenter, self._bars[i][1])


class RankChart(_Chart):
    """Horizontal bars, longest first."""

    ROW = 28

    def sizeHint(self) -> QSize:
        return QSize(320, 170)

    def set_counts(self, counts: list[tuple[str, int, str]]) -> None:
        """Show ``(name, value, tooltip)`` entries."""
        self._set([(name, name, value, tip) for name, value, tip in counts])

    def _slot(self, index: int) -> QRectF:
        return QRectF(0, 6 + index * self.ROW, self.width(), self.ROW)

    def _paint(self, painter: QPainter, colors: _Colors) -> None:
        metrics = QFontMetrics(self.font())
        names = min(self.width() * 0.5, max(metrics.horizontalAdvance(b[1]) for b in self._bars) + 12)
        highest = max(b[2] for b in self._bars)
        room = max(10.0, self.width() - names - metrics.horizontalAdvance(f"{highest:,}") - 14)
        for i, (_key, label, value, _tip) in enumerate(self._bars):
            slot = self._slot(i)
            painter.setPen(colors.text)
            painter.drawText(QRectF(0, slot.top(), names - 8, slot.height()), Qt.AlignRight | Qt.AlignVCenter,
                             metrics.elidedText(label, Qt.ElideMiddle, int(names - 8)))
            bar = QRectF(names, slot.top() + 6, max(2.0, room * value / highest), slot.height() - 12)
            painter.fillPath(_rounded_end(bar, False), colors.hover if i == self._current else colors.series)
            painter.setPen(colors.muted)
            painter.drawText(QRectF(bar.right() + 6, slot.top(), 80, slot.height()), Qt.AlignLeft | Qt.AlignVCenter, f"{value:,}")
        painter.setPen(colors.axis)
        painter.drawLine(QPointF(names, 6), QPointF(names, 6 + len(self._bars) * self.ROW))


def _round_step(highest: int) -> int:
    """Return a distance between axis marks that gives two to five round numbers."""
    rough = max(1.0, highest / 4)
    size = 10 ** math.floor(math.log10(rough))
    return max(1, int(next(m * size for m in (1, 2, 5, 10) if m * size >= rough)))


def load_chart_data(conn) -> tuple[list[tuple[str, str]], list[tuple[str, int, str]]]:
    """Return the findings for :class:`TimeChart` and the attackers for :class:`RankChart`."""
    when: list[tuple[str, str]] = []
    attackers: dict[str, list[str]] = {}
    rows = conn.execute(
        "SELECT timestamp, severity, title, observed_data FROM findings WHERE status != 'dismissed' ORDER BY id DESC LIMIT 20000"
    )
    for row in rows:
        when.append((row["timestamp"], row["severity"]))
        try:
            address = json.loads(row["observed_data"] or "{}").get("source_ip")
        except (ValueError, AttributeError):
            continue
        if address:
            attackers.setdefault(str(address), []).append(row["title"])
    top = sorted(attackers.items(), key=lambda item: (-len(item[1]), item[0]))[:5]
    return when, [(ip, len(titles), f"{len(titles)} finding(s)\n{ip}\n" + "\n".join(t[:70] for t in titles[:4])) for ip, titles in top]
