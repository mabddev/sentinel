"""Windows Defender Firewall configuration generator."""

from __future__ import annotations

from pathlib import Path
from typing import Optional

from sentinel.modules.config_builder.framework import ConfigGenerator, GeneratedConfig, ValidationResult


class WindowsFirewallGenerator(ConfigGenerator):
    """Generates Windows Defender Firewall configuration (netsh / PowerShell)."""

    config_type = "windows-firewall"
    platform = "windows"

    def generate(self, config_values: dict, template: str = "default") -> GeneratedConfig:
        lines = []
        lines.append("# SENTINEL-generated Windows Defender Firewall configuration")
        lines.append("# Apply with: PowerShell -ExecutionPolicy Bypass -File <file>.ps1")
        lines.append("")

        # Default policies
        default_in = config_values.get("default_incoming", "Block")
        default_out = config_values.get("default_outgoing", "Allow")
        lines.append(f"# Default inbound policy: {default_in}")
        lines.append(f"# Default outbound policy: {default_out}")
        lines.append("")

        # Firewall rules
        for rule in config_values.get("rules", []):
            name = rule.get("name", "SENTINEL-Rule")
            direction = rule.get("direction", "Inbound")
            action = rule.get("action", "Block")
            protocol = rule.get("protocol", "TCP")
            local_port = rule.get("local_port", "any")
            remote_port = rule.get("remote_port", "any")
            lines.append(
                f"New-NetFirewallRule -DisplayName \"{name}\" "
                f"-Direction {direction} -Action {action} "
                f"-Protocol {protocol} -LocalPort {local_port} -RemotePort {remote_port}"
            )

        content = "\n".join(lines) + "\n"
        validation = self.validate(content)
        return GeneratedConfig(
            config_type=self.config_type,
            platform=self.platform,
            content=content,
            template_name=template,
            generated_at=self._now(),
            validation=validation,
        )

    def validate(self, content: str) -> ValidationResult:
        errors: list[str] = []
        if "New-NetFirewallRule" not in content and "#" not in content:
            errors.append("No firewall rules or comments found")
        return ValidationResult(valid=len(errors) == 0, errors=errors)

    @staticmethod
    def _now() -> str:
        from datetime import datetime, timezone
        return datetime.now(timezone.utc).isoformat()

