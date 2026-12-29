"""User-defined tools: run any installed program from a saved template.

A template such as ``-r {file} --json`` is split into arguments first and the
placeholders are filled in afterwards, so a value can never add arguments of
its own or reach a shell.
"""

from __future__ import annotations

import re
import shlex
from pathlib import Path

from sentinel.modules.adapters.base import AdapterField, BaseAdapter
from sentinel.modules.adapters.helpers import bounded_lines

_PLACEHOLDER_RE = re.compile(r"\{([A-Za-z][A-Za-z0-9_ ]{0,30})\}")
_KINDS = {"file": "file", "folder": "directory", "directory": "directory"}
MAX_MATCHES = 500


def split_arguments(text: str) -> list[str]:
    """Split typed arguments, honouring quotes but keeping backslashes.

    ``shlex.split`` would treat the backslashes in Windows paths as escapes.
    """
    lexer = shlex.shlex(text, posix=True, punctuation_chars=False)
    lexer.whitespace_split = True
    lexer.escape = ""
    lexer.commenters = ""
    return list(lexer)


def validate_definition(definition: dict) -> list[str]:
    """Return the problems that stop a tool definition from being used."""
    errors = []
    if not str(definition.get("name") or "").strip():
        errors.append("Enter a name.")
    if not str(definition.get("executable") or "").strip():
        errors.append("Enter the program's name or full path.")
    try:
        split_arguments(str(definition.get("arguments") or ""))
    except ValueError as exc:
        errors.append(f"Arguments: {exc}.")
    try:
        re.compile(str(definition.get("pattern") or ""))
    except re.error as exc:
        errors.append(f"Match pattern: {exc}.")
    return errors


class CustomAdapter(BaseAdapter):
    """Adapter built from a definition saved in the settings."""

    version_args = ()  # an unknown program might do real work when asked for a version

    def __init__(self, definition: dict):
        self.definition = definition
        self.executable_name = str(definition["executable"]).strip()
        self.capabilities = ["custom"]
        self.requires_authorization = bool(definition.get("requires_authorization", True))
        self._template = split_arguments(str(definition.get("arguments") or ""))
        names = dict.fromkeys(n for part in self._template for n in _PLACEHOLDER_RE.findall(part))
        self.fields = tuple(
            AdapterField(n, n.replace("_", " ").capitalize(), _KINDS.get(n.lower(), "text"), required=True) for n in names
        )
        self._pattern = re.compile(definition["pattern"]) if definition.get("pattern") else None
        super().__init__()

    @property
    def adapter_id(self) -> str:
        return f"custom:{self.definition['name']}"

    @property
    def display_name(self) -> str:
        return str(self.definition["name"])

    @property
    def description(self) -> str:
        return str(self.definition.get("description") or "Custom tool")

    def validate_config(self, config: dict) -> list[str]:
        errors = []
        if self.requires_authorization and not config.get("authorized"):
            errors.append("Confirm that you are authorized to run this tool on the chosen input.")
        for field in self.fields:
            value = str(config.get(field.key) or "").strip()
            if not value:
                errors.append(f"{field.label} is required.")
            elif f"{{{field.key}}}" in self._template and value.startswith("-"):
                errors.append(f"{field.label} must not start with '-', which would make it an option.")
            elif field.kind == "file" and not Path(value).is_file():
                errors.append(f"{field.label} does not exist: {value}")
            elif field.kind == "directory" and not Path(value).is_dir():
                errors.append(f"{field.label} is not a folder: {value}")
        return errors

    def build_arguments(self, config: dict) -> list[str]:
        def fill(part: str) -> str:
            return _PLACEHOLDER_RE.sub(lambda m: str(config.get(m.group(1)) or m.group(0)), part)

        return [self.executable_name, *(fill(part) for part in self._template)]

    def parse_output(self, stdout: str, stderr: str) -> list[dict]:
        if self._pattern is None:
            return []
        matches = [line for line in bounded_lines(stdout, limit=100_000) if self._pattern.search(line)]
        return [
            {
                "category": "custom_tool_match",
                "severity": str(self.definition.get("severity") or "info"),
                "confidence": "low",
                "title": f"{self.display_name}: {line.strip()[:160]}",
                "explanation": "This output line matched the pattern saved with the tool.",
                "observed_data": {"line": line.strip()[:1000]},
            }
            for line in matches[:MAX_MATCHES]
        ]
