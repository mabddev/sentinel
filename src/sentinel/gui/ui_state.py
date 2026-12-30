"""Remembers how the user left the window: size, page, filters, and column widths."""

from __future__ import annotations

from typing import Any

from PySide6.QtCore import QByteArray, QEvent, QObject
from PySide6.QtWidgets import QAbstractItemView, QComboBox, QHeaderView, QLineEdit, QTableView, QWidget


class ColumnKeeper(QObject):
    """Lets the user drag the columns of a table that otherwise fit themselves to the content."""

    def __init__(self, table: QTableView):
        super().__init__(table)
        self._header = table.horizontalHeader()
        self._fitted: list[int] = []  # columns that go back to fitting the content
        self.changed = False
        self._header.installEventFilter(self)
        self._header.viewport().installEventFilter(self)
        self._header.sectionResized.connect(self._on_resized)
        self._pressed = False

    def _hold(self) -> None:
        self._fitted = [i for i in range(self._header.count()) if self._header.sectionResizeMode(i) == QHeaderView.ResizeToContents]
        for i in self._fitted:
            self._header.setSectionResizeMode(i, QHeaderView.Interactive)

    def eventFilter(self, _watched, event) -> bool:
        kind = event.type()
        if kind == QEvent.Enter and not self.changed and not self._fitted:
            self._hold()
        elif kind == QEvent.Leave and not self.changed:
            for i in self._fitted:
                self._header.setSectionResizeMode(i, QHeaderView.ResizeToContents)
            self._fitted = []
        elif kind == QEvent.MouseButtonPress:
            self._pressed = True
        elif kind == QEvent.MouseButtonRelease:
            self._pressed = False
        return False

    def _on_resized(self, *_sizes) -> None:
        self.changed = self.changed or self._pressed

    def widths(self) -> list[int]:
        return [self._header.sectionSize(i) for i in range(self._header.count())]

    def restore(self, widths: Any) -> None:
        if not isinstance(widths, list) or len(widths) != self._header.count() or not all(isinstance(w, int) and 0 <= w < 5000 for w in widths):
            return
        self._hold()
        for i, width in enumerate(widths):
            if width > 10:  # an empty column may have been hidden
                self._header.resizeSection(i, width)
        self.changed = True


class UiState:
    """Reads and writes the state of the main window's pages in a plain dictionary."""

    def __init__(self, store: dict, pages: dict[str, QWidget]):
        self._store = store
        self._tables: dict[str, ColumnKeeper] = {}
        self._filters: dict[str, QWidget] = {}
        for page, panel in pages.items():
            for name, widget in vars(panel).items():
                if isinstance(widget, QTableView) and isinstance(widget, QAbstractItemView):
                    self._tables[f"{page}.{name}"] = ColumnKeeper(widget)
            for name in getattr(panel, "REMEMBERED", ()):
                self._filters[f"{page}.{name}"] = getattr(panel, name)

    def restore(self) -> None:
        columns, filters = self._store.get("columns"), self._store.get("filters")
        for key, keeper in self._tables.items():
            keeper.restore((columns if isinstance(columns, dict) else {}).get(key))
        for key, widget in self._filters.items():
            value = (filters if isinstance(filters, dict) else {}).get(key)
            if isinstance(widget, QComboBox):
                index = widget.findData(value)
                if value is not None and index >= 0:
                    widget.setCurrentIndex(index)
            elif isinstance(widget, QLineEdit) and isinstance(value, str) and value:
                widget.setText(value)

    def save(self) -> None:
        self._store["columns"] = {key: keeper.widths() for key, keeper in self._tables.items() if keeper.changed}
        self._store["filters"] = {
            key: widget.currentData() if isinstance(widget, QComboBox) else widget.text() for key, widget in self._filters.items()
        }


def pack(data: QByteArray) -> str:
    return bytes(data.toBase64()).decode("ascii")


def unpack(text: Any) -> QByteArray:
    return QByteArray.fromBase64(str(text or "").encode("ascii", "ignore"))
