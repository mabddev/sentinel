"""Windows Defender Firewall configuration generator."""

from __future__ import annotations

from sentinel.modules.config_builder.framework import ConfigGenerator, GeneratedConfig, ValidationResult
from sentinel.modules.config_builder.validators import (
    validate_cidr_or_ip,
    validate_powershell_display_name,
    validate_port_token,
)

_DIRECTIONS = {"Inbound", "Outbound"}
_ACTIONS = {"Allow", "Block"}
_PROTOCOLS = {"TCP", "UDP"}


class WindowsFirewallGenerator(ConfigGenerator):
    """Generates Windows Defender Firewall configuration (netsh / PowerShell)."""

    config_type = "windows-firewall"
    platform = "windows"

    def generate(self, config_values: dict, template: str = "default") -> GeneratedConfig:
        lines = []
        errors: list[str] = []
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
            name = str(rule.get("name", "SENTINEL-Rule"))
            direction = str(rule.get("direction", "Inbound"))
            action = str(rule.get("action", "Block"))
            protocol = str(rule.get("protocol", "TCP"))
            local_port = str(rule.get("local_port", "any"))
            remote_port = str(rule.get("remote_port", "any"))
            local_addr = str(rule.get("local_address", "any")).strip()
            remote_addr = str(rule.get("remote_address", "any")).strip()

            name_err = validate_powershell_display_name(name)
            if name_err:
                errors.append(name_err)
                name = "SENTINEL-Rule"
            if direction not in _DIRECTIONS:
                errors.append(f"Invalid rule direction: {direction!r}")
                direction = "Inbound"
            if action not in _ACTIONS:
                errors.append(f"Invalid rule action: {action!r}")
                action = "Block"
            if protocol not in _PROTOCOLS:
                errors.append(f"Invalid rule protocol: {protocol!r}")
                protocol = "TCP"
            port_err = validate_port_token(local_port, allow_any=True)
            if port_err:
                errors.append(f"local_port: {port_err}")
                local_port = "any"
            port_err = validate_port_token(remote_port, allow_any=True)
            if port_err:
                errors.append(f"remote_port: {port_err}")
                remote_port = "any"

            addr_opts = ""
            for key, addr in (("-LocalAddress", local_addr), ("-RemoteAddress", remote_addr)):
                if addr.lower() == "any":
                    continue
                addr_err = validate_cidr_or_ip(addr)
                if addr_err:
                    errors.append(f"{key.lstrip('-')}: {addr_err}")
                    continue
                addr_opts += f' {key} "{addr}"'

            lines.append(
                f'New-NetFirewallRule -DisplayName "{name}" '
                f"-Direction {direction} -Action {action} "
                f"-Protocol {protocol} -LocalPort {local_port} -RemotePort {remote_port}{addr_opts}"
            )

        content = "\n".join(lines) + "\n"
        validation = self.validate(content)
        validation.errors = errors + validation.errors
        validation.valid = len(validation.errors) == 0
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
