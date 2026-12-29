"""Forms for the user's own rules, exceptions, and findings."""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Optional

from PySide6.QtWidgets import (
    QComboBox,
    QDialog,
    QDialogButtonBox,
    QFormLayout,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QSpinBox,
    QVBoxLayout,
    QWidget,
)

from sentinel.models.finding import Finding
from sentinel.modules.detection.rulebook import (
    EXCEPTION_FIELDS,
    GROUP_FIELDS,
    MATCH_TYPES,
    RULE_FIELDS,
    SEVERITIES,
    CustomRule,
    ExceptionEntry,
)


class _FormDialog(QDialog):
    """A form that stays open until :meth:`problem` finds nothing wrong."""

    def __init__(self, title: str, intro: str, parent: Optional[QWidget] = None):
        super().__init__(parent)
        self.setWindowTitle(title)
        self.setMinimumWidth(480)
        layout = QVBoxLayout(self)
        note = QLabel(intro)
        note.setObjectName("pageSubtitle")
        note.setWordWrap(True)
        layout.addWidget(note)
        self.form = QFormLayout()
        layout.addLayout(self.form)
        self.error_label = QLabel("")
        self.error_label.setWordWrap(True)
        layout.addWidget(self.error_label)
        buttons = QDialogButtonBox(QDialogButtonBox.Save | QDialogButtonBox.Cancel)
        buttons.accepted.connect(self._save)
        buttons.rejected.connect(self.reject)
        layout.addWidget(buttons)

    def problem(self) -> Optional[str]:
        raise NotImplementedError

    def _save(self) -> None:
        problem = self.problem()
        self.error_label.setText(problem or "")
        if not problem:
            self.accept()


def _combo(options: dict[str, str], chosen: str) -> QComboBox:
    box = QComboBox()
    for key, label in options.items():
        box.addItem(label, key)
    box.setCurrentIndex(max(0, box.findData(chosen)))
    return box


class CustomRuleDialog(_FormDialog):
    """Creates or edits a rule for log events."""

    def __init__(self, rule: Optional[CustomRule] = None, parent: Optional[QWidget] = None):
        super().__init__("Detection rule", "Reports log events that match, wherever the log came from.", parent)
        rule = rule or CustomRule(name="")
        self._rule_id = rule.rule_id
        self.name_edit = QLineEdit(rule.name)
        self.name_edit.setPlaceholderText("Login outside the office")
        self.severity_box = _combo({s: s.capitalize() for s in SEVERITIES}, rule.severity)
        self.field_box = _combo(RULE_FIELDS, rule.field)
        self.match_box = _combo(MATCH_TYPES, rule.match)
        self.value_edit = QLineEdit(rule.value)
        where = QHBoxLayout()
        where.addWidget(self.field_box)
        where.addWidget(self.match_box)
        self.count_spin = QSpinBox()
        self.count_spin.setRange(1, 1_000_000)
        self.count_spin.setValue(rule.count)
        self.minutes_spin = QSpinBox()
        self.minutes_spin.setRange(1, 10_080)
        self.minutes_spin.setValue(rule.minutes)
        self.minutes_spin.setSuffix(" minutes")
        self.group_box = _combo(GROUP_FIELDS, rule.group_by)
        often = QHBoxLayout()
        for widget in (self.count_spin, QLabel("time(s) within"), self.minutes_spin, QLabel("per"), self.group_box):
            often.addWidget(widget)
        self.form.addRow("Name:", self.name_edit)
        self.form.addRow("Severity:", self.severity_box)
        self.form.addRow("Look in:", where)
        self.form.addRow("Look for:", self.value_edit)
        self.form.addRow("Report after:", often)

    def rule(self) -> CustomRule:
        return CustomRule(
            name=self.name_edit.text().strip(), severity=self.severity_box.currentData(), field=self.field_box.currentData(),
            match=self.match_box.currentData(), value=self.value_edit.text(), count=self.count_spin.value(),
            minutes=self.minutes_spin.value(), group_by=self.group_box.currentData(), rule_id=self._rule_id,
        )

    def problem(self) -> Optional[str]:
        return self.rule().problem()


class ExceptionDialog(_FormDialog):
    """Creates an exception, optionally filled in from a finding."""

    def __init__(self, rules: dict[str, str], finding: Optional[dict] = None, parent: Optional[QWidget] = None):
        super().__init__(
            "Ignore findings", "Findings that match are left out now and in later scans, for example those from your own scanner.", parent
        )
        data = (finding or {}).get("observed_data") or {}
        field = next((f for f in ("source_ip", "username", "hostname") if data.get(f)), "title" if finding else "source_ip")
        self.rule_box = _combo({"": "Every rule", **rules}, (finding or {}).get("detection_rule") or "")
        self.field_box = _combo(EXCEPTION_FIELDS, field)
        self.value_edit = QLineEdit(str(data.get(field) or (finding or {}).get("title") or ""))
        self.value_edit.setPlaceholderText("10.0.0.5 or 10.0.0.0/24")
        self.note_edit = QLineEdit()
        self.note_edit.setPlaceholderText("Our own vulnerability scanner")
        self.form.addRow("Rule:", self.rule_box)
        self.form.addRow("Ignore when the:", self.field_box)
        self.form.addRow("Is:", self.value_edit)
        self.form.addRow("Reason (optional):", self.note_edit)

    def entry(self) -> ExceptionEntry:
        return ExceptionEntry(
            rule_id=self.rule_box.currentData(), field=self.field_box.currentData(),
            value=self.value_edit.text().strip(), note=self.note_edit.text().strip(),
        )

    def problem(self) -> Optional[str]:
        return self.entry().problem()


class FindingDialog(_FormDialog):
    """Records something the user noticed."""

    def __init__(self, parent: Optional[QWidget] = None):
        super().__init__("Add a finding", "Record something you noticed yourself. It appears in the story, timeline, and report.", parent)
        self.title_edit = QLineEdit()
        self.title_edit.setPlaceholderText("Unknown USB stick found at the server")
        self.severity_box = _combo({s: s.capitalize() for s in SEVERITIES}, "medium")
        self.confidence_box = _combo({c: c.capitalize() for c in ("low", "medium", "high")}, "medium")
        self.category_edit = QLineEdit("manual_note")
        self.details_edit = QLineEdit()
        self.address_edit = QLineEdit()
        self.user_edit = QLineEdit()
        self.form.addRow("Title:", self.title_edit)
        self.form.addRow("Severity:", self.severity_box)
        self.form.addRow("Confidence:", self.confidence_box)
        self.form.addRow("Category:", self.category_edit)
        self.form.addRow("Details:", self.details_edit)
        self.form.addRow("Source IP (optional):", self.address_edit)
        self.form.addRow("Username (optional):", self.user_edit)

    def finding(self) -> Finding:
        now = datetime.now(timezone.utc).isoformat()
        observed = {"source_ip": self.address_edit.text().strip(), "username": self.user_edit.text().strip()}
        return Finding(
            finding_id=f"manual-{uuid.uuid4().hex[:10]}", category=self.category_edit.text().strip() or "manual_note",
            severity=self.severity_box.currentData(), confidence=self.confidence_box.currentData(),
            title=self.title_edit.text().strip(), explanation=self.details_edit.text().strip(),
            observed_data={k: v for k, v in observed.items() if v}, timestamp=now,
        )

    def problem(self) -> Optional[str]:
        return None if self.title_edit.text().strip() else "Enter a title."
