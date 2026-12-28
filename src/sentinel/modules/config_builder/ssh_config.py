"""OpenSSH client/server configuration generator."""

from __future__ import annotations

from pathlib import Path
from typing import Optional

from sentinel.modules.config_builder.framework import ConfigGenerator, GeneratedConfig, ValidationResult


class SSHConfigGenerator(ConfigGenerator):
    """Generates OpenSSH client or server configuration."""

    config_type = "ssh-config"
    platform = "linux"  # also works on Windows with OpenSSH

    def generate(self, config_values: dict, template: str = "default") -> GeneratedConfig:
        mode = config_values.get("mode", "client")  # client | server
        lines = []
        lines.append("# SENTINEL-generated OpenSSH configuration")
        lines.append("# Do not edit manually — use SENTINEL Configuration Builder")
        lines.append("")

        if mode == "client":
            lines.append(self._generate_client(config_values))
        else:
            lines.append(self._generate_server(config_values))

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

    def _generate_client(self, config_values: dict) -> str:
        lines = ["Host *"]
        lines.append(f"  ForwardAgent {config_values.get('forward_agent', 'no')}")
        lines.append(f"  ForwardX11 {config_values.get('forward_x11', 'no')}")
        lines.append(f"  PasswordAuthentication {config_values.get('password_auth', 'no')}")
        lines.append(f"  PubkeyAuthentication {config_values.get('pubkey_auth', 'yes')}")
        lines.append(f"  StrictHostKeyChecking {config_values.get('strict_host_key', 'yes')}")
        return "\n".join(lines)

    def _generate_server(self, config_values: dict) -> str:
        lines = ["# SSH server configuration"]
        lines.append(f"Port {config_values.get('port', 22)}")
        lines.append(f"PermitRootLogin {config_values.get('permit_root_login', 'no')}")
        lines.append(f"PasswordAuthentication {config_values.get('password_auth', 'no')}")
        lines.append(f"PubkeyAuthentication {config_values.get('pubkey_auth', 'yes')}")
        lines.append(f"X11Forwarding {config_values.get('x11_forwarding', 'no')}")
        lines.append(f"MaxAuthTries {config_values.get('max_auth_tries', 3)}")
        return "\n".join(lines)

    def validate(self, content: str) -> ValidationResult:
        errors: list[str] = []
        warnings: list[str] = []
        if "PasswordAuthentication no" not in content and "PasswordAuthentication yes" not in content:
            warnings.append("PasswordAuthentication not explicitly set")
        if "PubkeyAuthentication yes" not in content:
            warnings.append("Consider enabling PubkeyAuthentication")
        return ValidationResult(valid=len(errors) == 0, errors=errors, warnings=warnings)

    @staticmethod
    def _now() -> str:
        from datetime import datetime, timezone
        return datetime.now(timezone.utc).isoformat()

