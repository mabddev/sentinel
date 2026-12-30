"""Adds an AI service that speaks OpenAI's format."""

from __future__ import annotations

from typing import Optional

from PySide6.QtWidgets import QComboBox, QDialog, QDialogButtonBox, QFormLayout, QLabel, QLineEdit, QVBoxLayout, QWidget

from sentinel.modules.ai.openai_provider import endpoint_problem

# Name, address, key variable: only fills in the form
_KNOWN = (
    ("Groq", "https://api.groq.com/openai/v1", "GROQ_API_KEY"),
    ("Mistral AI", "https://api.mistral.ai/v1", "MISTRAL_API_KEY"),
    ("DeepSeek", "https://api.deepseek.com", "DEEPSEEK_API_KEY"),
    ("OpenRouter", "https://openrouter.ai/api/v1", "OPENROUTER_API_KEY"),
    ("LM Studio on this computer", "http://localhost:1234/v1", ""),
)


class ProviderDialog(QDialog):
    """Asks for a name, an address, and where the key is kept."""

    def __init__(self, parent: Optional[QWidget] = None):
        super().__init__(parent)
        self.setWindowTitle("Add AI provider")
        self.resize(520, 220)
        layout = QVBoxLayout(self)
        note = QLabel("Works with every service that offers an OpenAI-compatible address. Its website lists the address and the model names.")
        note.setWordWrap(True)
        layout.addWidget(note)
        form = QFormLayout()
        self.name_box = QComboBox()
        self.name_box.setEditable(True)
        self.name_box.addItems([name for name, _url, _env in _KNOWN])
        self.name_box.setCurrentIndex(-1)
        self.name_box.activated.connect(self._fill)
        self.url_edit = QLineEdit()
        self.url_edit.setPlaceholderText("https://api.example.com/v1")
        self.env_edit = QLineEdit()
        self.env_edit.setPlaceholderText("Optional, for example EXAMPLE_API_KEY")
        form.addRow("Name:", self.name_box)
        form.addRow("Address:", self.url_edit)
        form.addRow("Key variable:", self.env_edit)
        layout.addLayout(form)
        self.problem = QLabel("")
        self.problem.setWordWrap(True)
        layout.addWidget(self.problem)
        buttons = QDialogButtonBox(QDialogButtonBox.Ok | QDialogButtonBox.Cancel)
        buttons.accepted.connect(self._check)
        buttons.rejected.connect(self.reject)
        layout.addWidget(buttons)

    def _fill(self, index: int) -> None:
        _name, url, env = _KNOWN[index]
        self.url_edit.setText(url)
        self.env_edit.setText(env)

    def _check(self) -> None:
        name, url, env = self.values()
        problem = "Enter a name." if not name else endpoint_problem(url, local_only=False)
        self.problem.setText(problem or "")
        if not problem:
            self.accept()

    def values(self) -> tuple[str, str, str]:
        return self.name_box.currentText().strip(), self.url_edit.text().strip(), self.env_edit.text().strip()
