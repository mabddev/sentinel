"""The filter box with saved searches, and the page that searches everything."""

from __future__ import annotations

from pathlib import Path
from typing import Iterable, Optional

from PySide6.QtCore import QTimer, Signal
from PySide6.QtWidgets import QInputDialog, QLabel, QLineEdit, QMenu, QPushButton, QTableWidgetItem, QVBoxLayout, QWidget

from sentinel.core.job_manager import JobManager
from sentinel.gui.widgets import PageHeader, make_table
from sentinel.modules.find import find_everywhere

HELP = (
    "Words are combined: failed password\n"
    'Exact words: "failed password"\n'
    "Without a word: -sshd\n"
    "In one field: {fields}\n"
    'Time (UTC): after:2026-01-15  before:"2026-01-15 09:30"'
)


def search_help(fields: Iterable[str]) -> str:
    return HELP.format(fields="  ".join(f"{name}:…" for name in fields))


class SavedSearches(QPushButton):
    """A menu of searches the user saved, with a few examples."""

    def __init__(self, box: QLineEdit, name: str, examples: Iterable[str], parent: Optional[QWidget] = None):
        super().__init__("Saved searches", parent)
        self._box, self._name, self._examples = box, name, tuple(examples)
        self._store: dict = {}
        self._menu = QMenu(self)
        self._menu.aboutToShow.connect(self._fill)
        self.setMenu(self._menu)

    def use_store(self, store: dict) -> None:
        self._store = store

    @property
    def _saved(self) -> dict[str, str]:
        everything = self._store.setdefault("searches", {})
        return everything.setdefault(self._name, {})

    def save(self, title: str) -> None:
        """Keep the current search under a name."""
        if title.strip() and self._box.text().strip():
            self._saved[title.strip()] = self._box.text().strip()

    def _fill(self) -> None:
        self._menu.clear()
        self._menu.addAction("Save this search…", self._ask).setEnabled(bool(self._box.text().strip()))
        for title, text in self._saved.items():
            self._menu.addAction(title.replace("&", "&&"), lambda t=text: self._box.setText(t))
        if self._saved:
            remove = self._menu.addMenu("Remove")
            for title in self._saved:
                remove.addAction(title.replace("&", "&&"), lambda t=title: self._saved.pop(t, None))
        self._menu.addSection("Examples")
        for text in self._examples:
            self._menu.addAction(text, lambda t=text: self._box.setText(t))

    def _ask(self) -> None:
        title, accepted = QInputDialog.getText(self, "Save search", "Name:", text=self._box.text().strip())
        if accepted:
            self.save(title)


class SearchPage(QWidget):
    """Lists findings, events, captures, and files that contain a text."""

    chosen = Signal(dict)

    def __init__(self, db_path: Path, job_manager: JobManager, parent: Optional[QWidget] = None):
        super().__init__(parent)
        self._db_path, self._jobs = Path(db_path), job_manager
        self._job_id: Optional[str] = None
        self._text, self._shown, self._results = "", "", []
        self._timer = QTimer(self)
        self._timer.setSingleShot(True)
        self._timer.setInterval(300)
        self._timer.timeout.connect(self._run)
        job_manager.job_completed.connect(self._on_completed)
        job_manager.job_failed.connect(self._on_failed)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(20, 18, 20, 16)
        layout.addWidget(PageHeader("Search results", "Press Enter or double-click to open a result. Esc goes back."))
        self.table = make_table(["Where", "Result", "Details"], stretch=1)
        self.table.cellActivated.connect(lambda row, _column: self.open_row(row))
        layout.addWidget(self.table, stretch=1)
        self.status = QLabel("")
        self.status.setObjectName("pageSubtitle")
        layout.addWidget(self.status)

    def set_db_path(self, db_path: Path) -> None:
        self._db_path = Path(db_path)

    def search(self, text: str) -> None:
        self._text = text.strip()
        self.status.setText("Searching…")
        self._timer.start()

    def _run(self) -> None:
        if self._job_id is None and self._text:
            text, db_path = self._text, self._db_path
            self._job_id = self._jobs.submit(lambda: (text, find_everywhere(db_path, text)))

    def _on_completed(self, job_id: str, result) -> None:
        if job_id != self._job_id:
            return
        self._job_id = None
        self._shown, self._results = result
        if self._shown != self._text:
            self._timer.start()  # the user typed on
            return
        self.table.setRowCount(len(self._results))
        for r, row in enumerate(self._results):
            for c, value in enumerate((row["kind"], row["title"], row["detail"])):
                item = QTableWidgetItem(value)
                item.setToolTip(value)
                self.table.setItem(r, c, item)
        if self._results:
            self.table.selectRow(0)
        self.status.setText(f"{len(self._results)} result(s) for '{self._shown}'." if self._results else f"Nothing contains '{self._shown}'. Try a shorter text.")

    def _on_failed(self, job_id: str, error: str) -> None:
        if job_id == self._job_id:
            self._job_id = None
            self.status.setText(f"The search did not work: {error}")

    def open_row(self, row: int) -> None:
        if 0 <= row < len(self._results):
            self.chosen.emit(self._results[row])
