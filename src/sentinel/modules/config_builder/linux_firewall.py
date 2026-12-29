"""Linux firewall configuration generators (UFW, nftables, firewalld).

Per project specification section 12.1:
- Linux firewall: UFW, nftables, firewalld
"""

from __future__ import annotations

from pathlib import Path
from typing import Optional

from sentinel.modules.config_builder.framework import ConfigGenerator, GeneratedConfig, ValidationResult
from sentinel.modules.config_builder.validators import validate_port_spec, validate_zone
from xml.sax.saxutils import escape, quoteattr


class UFWGenerator(ConfigGenerator):
    """Generates UFW (Uncomplicated Firewall) configuration for Linux."""

    config_type = "ufw-firewall"
    platform = "linux"

    def generate(self, config_values: dict, template: str = "default") -> GeneratedConfig:
        lines = []
        lines.append("# SENTINEL-generated UFW configuration")
        lines.append("# Do not edit manually — use SENTINEL Configuration Builder")
        lines.append("")

        # Default policies
        default_in = config_values.get("default_incoming", "deny")
        default_out = config_values.get("default_outgoing", "allow")
        lines.append(f"DEFAULT_INPUT_POLICY=\"{default_in}\"")
        lines.append(f"DEFAULT_OUTPUT_POLICY=\"{default_out}\"")
        lines.append(f"DEFAULT_FORWARD_POLICY=\"{config_values.get('default_forward', 'deny')}\"")
        lines.append("")

        # Allowed services/ports
        port_errors: list[str] = []
        allowed_ports = config_values.get("allowed_ports", [])
        if allowed_ports:
            lines.append("# Allowed ports")
            for port in allowed_ports:
                spec = str(port)
                err = validate_port_spec(spec)
                if err:
                    port_errors.append(err)
                    continue
                lines.append(f"{spec}")
            lines.append("")

        # Denied ports
        denied_ports = config_values.get("denied_ports", [])
        if denied_ports:
            lines.append("# Denied ports")
            for port in denied_ports:
                spec = str(port)
                err = validate_port_spec(spec)
                if err:
                    port_errors.append(err)
                    continue
                lines.append(f"deny {spec}")
            lines.append("")

        # Logging
        if config_values.get("logging", True):
            lines.append("logging=on")

        content = "\n".join(lines) + "\n"
        validation = self.validate(content)
        validation.errors = port_errors + validation.errors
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
        warnings: list[str] = []
        if "DEFAULT_INPUT_POLICY" not in content:
            errors.append("Missing DEFAULT_INPUT_POLICY")
        if "DEFAULT_OUTPUT_POLICY" not in content:
            errors.append("Missing DEFAULT_OUTPUT_POLICY")
        return ValidationResult(valid=len(errors) == 0, errors=errors, warnings=warnings)

    @staticmethod
    def _now() -> str:
        from datetime import datetime, timezone
        return datetime.now(timezone.utc).isoformat()


class NftablesGenerator(ConfigGenerator):
    """Generates nftables configuration for Linux."""

    config_type = "nftables-firewall"
    platform = "linux"

    def generate(self, config_values: dict, template: str = "default") -> GeneratedConfig:
        lines = []
        lines.append("#!/usr/sbin/nft -f")
        lines.append("# SENTINEL-generated nftables configuration")
        lines.append("flush ruleset")
        lines.append("")

        lines.append("table inet filter {")
        lines.append("  chain input {")
        lines.append("    type filter hook input priority 0; policy drop;")
        lines.append("")

        # Allow established/related
        lines.append("    ct state established,related accept")
        lines.append("")

        # Allow loopback
        lines.append("    iifname \"lo\" accept")
        lines.append("")

        # Allowed ports
        port_errors: list[str] = []
        for port in config_values.get("allowed_ports", []):
            spec = str(port)
            err = validate_port_spec(spec)
            if err:
                port_errors.append(err)
                continue
            proto = "tcp" if "/" not in spec else spec.split("/")[1]
            port_num = spec.split("/")[0]
            lines.append(f"    {proto} dport {port_num} accept")

        lines.append("  }")
        lines.append("  chain output {")
        lines.append("    type filter hook output priority 0; policy accept;")
        lines.append("  }")
        lines.append("}")
        lines.append("")

        content = "\n".join(lines) + "\n"
        validation = self.validate(content)
        validation.errors = port_errors + validation.errors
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
        if "table inet filter" not in content:
            errors.append("Missing table definition")
        if "chain input" not in content:
            errors.append("Missing input chain")
        return ValidationResult(valid=len(errors) == 0, errors=errors)

    @staticmethod
    def _now() -> str:
        from datetime import datetime, timezone
        return datetime.now(timezone.utc).isoformat()


class FirewalldGenerator(ConfigGenerator):
    """Generates firewalld configuration for Linux with XML-safe escaping."""

    config_type = "firewalld-firewall"
    platform = "linux"

    def generate(self, config_values: dict, template: str = "default") -> GeneratedConfig:
        raw_zone = str(config_values.get("zone", "public"))
        errors: list[str] = []
        zone_err = validate_zone(raw_zone)
        if zone_err:
            errors.append(zone_err)

        lines = []
        lines.append('<?xml version="1.0" encoding="utf-8"?>')
        lines.append("<zone>")
        lines.append(f"  <short>{escape('SENTINEL ' + raw_zone)}</short>")
        lines.append("  <description>SENTINEL-generated firewalld zone</description>")

        for port in config_values.get("allowed_ports", []):
            spec = str(port)
            err = validate_port_spec(spec)
            if err:
                errors.append(err)
                continue
            proto = "tcp" if "/" not in spec else spec.split("/")[1]
            port_num = spec.split("/")[0]
            lines.append(f"  <port port={quoteattr(port_num)} protocol={quoteattr(proto)}/>")

        lines.append('  <service name="dhcpv6-client"/>')
        lines.append("</zone>")
        lines.append("")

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
        import xml.etree.ElementTree as ET

        errors: list[str] = []
        if "<zone>" not in content:
            errors.append("Missing zone element")
        if "</zone>" not in content:
            errors.append("Missing closing zone element")
        try:
            root = ET.fromstring(content)
            if root.tag != "zone":
                errors.append(f"XML root element must be 'zone', got {root.tag!r}")
        except ET.ParseError as exc:
            errors.append(f"Malformed XML: {exc}")
        return ValidationResult(valid=len(errors) == 0, errors=errors)

    @staticmethod
    def _now() -> str:
        from datetime import datetime, timezone
        return datetime.now(timezone.utc).isoformat()

