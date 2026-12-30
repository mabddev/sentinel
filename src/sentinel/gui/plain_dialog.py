"""Shows a text in plain words, which the chosen AI model can write again."""

from __future__ import annotations

from typing import Callable, Optional

from PySide6.QtCore import Signal
from PySide6.QtGui import QGuiApplication
from PySide6.QtWidgets import QCheckBox, QDialog, QHBoxLayout, QLabel, QPlainTextEdit, QPushButton, QVBoxLayout, QWidget

from sentinel.gui.ai_panel import AIAssistantPanel


class PlainWordsDialog(QDialog):
    """The text is made on this computer.  Nothing is sent unless the user agrees and presses the button."""

    setup_requested = Signal()
    used = Signal(str)  # the answer, when it is something to use, such as a search

    def __init__(self, ai: AIAssistantPanel, title: str, text: str, prompt: str, *, answer: Optional[Callable[[str], str]] = None,
                 parent: Optional[QWidget] = None):
        super().__init__(parent)
        self._ai, self._prompt, self._answer = ai, prompt, answer
        self._job_id: Optional[str] = None
        self._result = ""
        self.setWindowTitle(title)
        self.resize(660, 480 if answer is None else 260)
        layout = QVBoxLayout(self)
        self.text = QPlainTextEdit(text)
        self.text.setReadOnly(True)
        self.text.setAccessibleName(title)
        layout.addWidget(self.text, stretch=1)
        self.note = QLabel("")
        self.note.setObjectName("pageSubtitle")
        self.note.setWordWrap(True)
        layout.addWidget(self.note)
        ready = ai.ready
        self.consent = QCheckBox(f"Send this to {ai.provider_name}. Addresses, names, and secrets are hidden first.")
        self.consent.setVisible(ready and ai.needs_consent)
        self.consent.toggled.connect(lambda _on: self._update())
        layout.addWidget(self.consent)
        row = QHBoxLayout()
        self.ai_btn = QPushButton(("Write the search with AI" if answer else "Explain with AI") if ready else "Set up AI…")
        self.ai_btn.setToolTip("" if ready else "Choose a cloud service or a model on this computer. The text above works without it.")
        self.ai_btn.clicked.connect(self.ask if ready else self._set_up)
        row.addWidget(self.ai_btn)
        row.addStretch(1)
        self.use_btn = QPushButton("Use this search")
        self.use_btn.setVisible(answer is not None)
        self.use_btn.clicked.connect(self._use)
        self.copy_btn = QPushButton("Copy")
        self.copy_btn.clicked.connect(lambda: QGuiApplication.clipboard().setText(self.text.toPlainText()))
        close = QPushButton("Close")
        close.clicked.connect(self.reject)
        for button in (self.use_btn, self.copy_btn, close):
            row.addWidget(button)
        layout.addLayout(row)
        close.setDefault(True)
        ai._job_manager.job_completed.connect(self._on_completed)
        ai._job_manager.job_failed.connect(self._on_failed)
        self._ready = ready
        self._update()

    def _update(self) -> None:
        self.ai_btn.setEnabled(not self._ready or (self._job_id is None and (self.consent.isChecked() or not self._ai.needs_consent)))
        self.use_btn.setEnabled(bool(self._result))

    def _set_up(self) -> None:
        self.reject()
        self.setup_requested.emit()

    def ask(self) -> None:
        """Send the text to the model."""
        if self._job_id is None and (self.consent.isChecked() or not self._ai.needs_consent):
            self._job_id = self._ai.ask_once(self._prompt)
            self.note.setText(f"Waiting for {self._ai.provider_name}…")
            self._update()

    def _on_completed(self, job_id: str, response) -> None:
        if self._job_id is None or job_id != self._job_id:
            return
        self._job_id = None
        if response.error or not response.consent_obtained:
            self.note.setText(f"The model gave no answer. {response.error or ''}".strip())
        else:
            answer = self._ai.answer_of(response)
            if self._answer:
                answer = self._result = self._answer(answer)
            if answer:
                self.text.setPlainText(answer)
                self.note.setText(f"Written by {response.model or response.provider}. It can be wrong, so check it against the evidence.")
            else:
                self.note.setText("The model did not answer with a search. Try other words.")
        self._update()

    def _on_failed(self, job_id: str, error: str) -> None:
        if self._job_id is not None and job_id == self._job_id:
            self._job_id = None
            self.note.setText(f"The model could not be asked. {error}")
            self._update()

    def _use(self) -> None:
        self.accept()
        self.used.emit(self._result)
