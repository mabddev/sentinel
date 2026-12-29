"""Dialog for adding or editing a user-defined tool."""

from __future__ import annotations

from typing import Optional

from PySide6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QDialog,
    QDialogButtonBox,
    QFileDialog,
    QFormLayout,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QPushButton,
    QVBoxLayout,
)

from sentinel.modules.adapters.custom_adapter import validate_definition


class CustomToolDialog(QDialog):
    """Collects the name, program, and argument template of a tool."""

    def __init__(self, definition: Optional[dict] = None, taken_names: set[str] = frozenset(), parent=None):
        super().__init__(parent)
        definition = definition or {}
        self._taken = {n.lower() for n in taken_names}
        self.setWindowTitle("Edit tool" if definition else "Add tool")
        self.setMinimumWidth(540)

        layout = QVBoxLayout(self)
        form = QFormLayout()
        form.setFieldGrowthPolicy(QFormLayout.ExpandingFieldsGrow)
        self.name_edit = QLineEdit(definition.get("name", ""))
        form.addRow("Name:", self.name_edit)

        self.executable_edit = QLineEdit(definition.get("executable", ""))
        self.executable_edit.setPlaceholderText("Program on PATH, or a full path")
        browse = QPushButton("Browse…")
        browse.clicked.connect(self._browse)
        row = QHBoxLayout()
        row.addWidget(self.executable_edit, stretch=1)
        row.addWidget(browse)
        form.addRow("Program:", row)

        self.arguments_edit = QLineEdit(definition.get("arguments", ""))
        self.arguments_edit.setPlaceholderText("-r {file} --limit {count}")
        form.addRow("Arguments:", self.arguments_edit)
        hint = QLabel("Each {name} becomes a box to fill in. {file} and {folder} also get a Browse button.")
        hint.setObjectName("pageSubtitle")
        hint.setWordWrap(True)
        form.addRow("", hint)

        self.description_edit = QLineEdit(definition.get("description", ""))
        form.addRow("Description:", self.description_edit)
        self.pattern_edit = QLineEdit(definition.get("pattern", ""))
        self.pattern_edit.setPlaceholderText("Optional, for example: error|denied")
        self.pattern_edit.setToolTip("Regular expression. Each output line that matches becomes a finding.")
        form.addRow("Match pattern:", self.pattern_edit)
        self.severity_combo = QComboBox()
        self.severity_combo.addItems(["info", "low", "medium", "high", "critical"])
        self.severity_combo.setCurrentText(definition.get("severity", "info"))
        form.addRow("Severity of matches:", self.severity_combo)
        self.auth_cb = QCheckBox("Ask me to confirm authorization before each run")
        self.auth_cb.setChecked(definition.get("requires_authorization", True))
        form.addRow("", self.auth_cb)
        layout.addLayout(form)

        self.error_label = QLabel("")
        self.error_label.setWordWrap(True)
        self.error_label.setStyleSheet("color: #DC2626;")
        layout.addWidget(self.error_label)
        buttons = QDialogButtonBox(QDialogButtonBox.Save | QDialogButtonBox.Cancel)
        buttons.accepted.connect(self.accept)
        buttons.rejected.connect(self.reject)
        layout.addWidget(buttons)

    def _browse(self) -> None:
        path, _ = QFileDialog.getOpenFileName(self, "Choose a program")
        if path:
            self.executable_edit.setText(path)

    def definition(self) -> dict:
        """Return the tool as entered."""
        return {
            "name": self.name_edit.text().strip(),
            "executable": self.executable_edit.text().strip(),
            "arguments": self.arguments_edit.text().strip(),
            "description": self.description_edit.text().strip(),
            "pattern": self.pattern_edit.text(),
            "severity": self.severity_combo.currentText(),
            "requires_authorization": self.auth_cb.isChecked(),
        }

    def accept(self) -> None:
        definition = self.definition()
        errors = validate_definition(definition)
        if definition["name"].lower() in self._taken:
            errors.append("Another custom tool already has this name.")
        if errors:
            self.error_label.setText(" ".join(errors))
            return
        super().accept()
