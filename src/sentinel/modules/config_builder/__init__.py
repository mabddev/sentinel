"""Configuration Builder package for SENTINEL.

Generates configuration files from GUI controls such as checkboxes,
dropdowns, validated text fields, and numeric inputs.

Per project specification section 12:
- Generates preview before any changes
- Validates syntax and internal consistency
- Shows human-readable diff against existing configuration
- Exports generated file
- Applies only after separate explicit confirmation
- Backs up existing files before replacement
- Never overwrites silently
- Provides dry-run/validation-only mode
- Rollback instructions and recovery support
"""

from sentinel.modules.config_builder.framework import (
    ConfigGenerator,
    ConfigTemplate,
    GeneratedConfig,
    ValidationResult,
)
from sentinel.modules.config_builder.linux_firewall import UFWGenerator, NftablesGenerator, FirewalldGenerator
from sentinel.modules.config_builder.windows_firewall import WindowsFirewallGenerator
from sentinel.modules.config_builder.ssh_config import SSHConfigGenerator

__all__ = [
    "ConfigGenerator",
    "ConfigTemplate",
    "GeneratedConfig",
    "ValidationResult",
    "UFWGenerator",
    "NftablesGenerator",
    "FirewalldGenerator",
    "WindowsFirewallGenerator",
    "SSHConfigGenerator",
]
