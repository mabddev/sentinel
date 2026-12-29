"""Configuration generation framework for SENTINEL.

Provides the base classes and data models for configuration generators.
Each generator produces a preview, validates the output, and supports
diff, export, backup, and rollback workflows.

Per project specification section 12.2 (Required workflow):
1. Select target platform and configuration type
2. Select profile or start from empty template
3. Adjust values through validated GUI controls
4. Generate a preview
5. Validate syntax and internal consistency
6. Show human-readable diff against existing configuration
7. Export the generated file
8. Optionally apply after separate explicit confirmation
"""

from __future__ import annotations

import difflib
import hashlib
import os
import shutil
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from sentinel.core.logging import get_logger

log = get_logger(__name__)


@dataclass
class ValidationResult:
    """Result of validating a generated configuration."""

    valid: bool
    errors: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)


@dataclass
class GeneratedConfig:
    """A generated configuration ready for preview or export."""

    config_type: str  # e.g. "ufw-firewall", "windows-firewall", "ssh-config"
    platform: str  # "linux" | "windows"
    content: str
    template_name: str
    generated_at: str
    validation: ValidationResult
    source_path: Optional[Path] = None  # existing config being replaced

    def to_dict(self) -> dict:
        return {
            "config_type": self.config_type,
            "platform": self.platform,
            "content": self.content,
            "template_name": self.template_name,
            "generated_at": self.generated_at,
            "validation": {
                "valid": self.validation.valid,
                "errors": self.validation.errors,
                "warnings": self.validation.warnings,
            },
        }


@dataclass
class ConfigTemplate:
    """A configuration template definition."""

    id: str
    name: str
    description: str
    platform: str
    config_type: str
    fields: list[dict]  # GUI control definitions


class ConfigGenerator:
    """Base class for configuration generators.

    Subclasses implement:
    - ``generate(config_values)`` -> GeneratedConfig
    - ``validate(content)`` -> ValidationResult
    - ``diff(existing_path, generated)`` -> str (unified diff)
    """

    config_type: str = ""
    platform: str = ""

    def generate(self, config_values: dict, template: str = "default") -> GeneratedConfig:
        """Generate configuration content from validated values."""
        raise NotImplementedError

    def validate(self, content: str) -> ValidationResult:
        """Validate generated configuration syntax and consistency."""
        return ValidationResult(valid=True)

    def diff(self, existing_path: Optional[Path], generated: GeneratedConfig) -> str:
        """Produce a human-readable unified diff between existing and generated."""
        existing_lines = []
        if existing_path and existing_path.is_file():
            try:
                existing_lines = existing_path.read_text(encoding="utf-8").splitlines(keepends=True)
            except OSError as exc:
                log.warning("Cannot read existing config %s: %s", existing_path, exc)

        generated_lines = generated.content.splitlines(keepends=True)

        diff = difflib.unified_diff(
            existing_lines,
            generated_lines,
            fromfile=str(existing_path) if existing_path else "(none)",
            tofile="generated",
            lineterm="",
        )
        return "\n".join(diff)

    def backup(self, file_path: Path) -> Optional[Path]:
        """Back up an existing file before replacement.  Returns backup path."""
        if not file_path.is_file():
            return None
        timestamp = datetime.now(timezone.utc).strftime("%Y%m%d%H%M%S%f")
        backup_path = file_path.with_suffix(f"{file_path.suffix}.sentinel-backup-{timestamp}")
        counter = 1
        while backup_path.exists():
            backup_path = file_path.with_suffix(f"{file_path.suffix}.sentinel-backup-{timestamp}-{counter}")
            counter += 1
        try:
            shutil.copy2(file_path, backup_path)
            log.info("Backed up %s to %s", file_path, backup_path)
            return backup_path
        except OSError as exc:
            log.exception("Failed to back up %s: %s", file_path, exc)
            return None

    def apply(self, file_path: Path, generated: GeneratedConfig) -> Optional[Path]:
        """Apply generated configuration to file_path.

        Backs up existing file first.  Returns backup path or None if
        no existing file existed.
        """
        backup_path = self.backup(file_path)
        try:
            file_path.parent.mkdir(parents=True, exist_ok=True)
            # Bytes, not text: Windows would turn LF into CRLF and break Linux configs.
            file_path.write_bytes(generated.content.encode("utf-8"))
            log.info("Applied configuration to %s", file_path)
        except OSError as exc:
            log.exception("Failed to apply configuration to %s: %s", file_path, exc)
            raise
        return backup_path

    def rollback(self, backup_path: Path, target_path: Path) -> Path:
        """Restore a SENTINEL backup over ``target_path`` non-destructively.

        Both paths must be files in the same directory, and the backup name must
        carry the ``.sentinel-backup-`` marker so arbitrary unrelated files
        cannot be used as rollback sources.  The current target content is
        backed up before being replaced.
        """
        backup_path = Path(backup_path)
        target_path = Path(target_path)
        if not backup_path.is_file():
            raise FileNotFoundError(f"Backup not found: {backup_path}")
        if ".sentinel-backup-" not in backup_path.name:
            raise ValueError("Selected file is not a SENTINEL backup (.sentinel-backup-*)")
        if backup_path.resolve().parent != target_path.resolve().parent:
            raise ValueError("Backup and target must be in the same directory")
        if backup_path.resolve() == target_path.resolve():
            raise ValueError("Backup and target cannot be the same file")
        # Preserve current state before restoring.
        self.backup(target_path)
        shutil.copy2(backup_path, target_path)
        log.info("Rolled back %s from %s", target_path, backup_path)
        return target_path

    def compute_hash(self, content: str) -> str:
        """Compute SHA-256 digest of configuration content."""
        return hashlib.sha256(content.encode("utf-8")).hexdigest()

