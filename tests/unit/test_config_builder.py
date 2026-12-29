"""Tests for Configuration Builder framework and generators."""

import tempfile
from pathlib import Path

import pytest

from sentinel.modules.config_builder.framework import ConfigGenerator, GeneratedConfig, ValidationResult
from sentinel.modules.config_builder.linux_firewall import UFWGenerator, NftablesGenerator, FirewalldGenerator
from sentinel.modules.config_builder.windows_firewall import WindowsFirewallGenerator
from sentinel.modules.config_builder.ssh_config import SSHConfigGenerator


# ------------------------------------------------------------------ #
# ValidationResult
# ------------------------------------------------------------------ #
def test_validation_result():
    vr = ValidationResult(valid=True)
    assert vr.valid is True
    assert vr.errors == []
    assert vr.warnings == []

    vr = ValidationResult(valid=False, errors=["err1"], warnings=["warn1"])
    assert vr.valid is False
    assert vr.errors == ["err1"]
    assert vr.warnings == ["warn1"]


# ------------------------------------------------------------------ #
# UFW Generator
# ------------------------------------------------------------------ #
def test_ufw_generate():
    gen = UFWGenerator()
    result = gen.generate(
        {
            "default_incoming": "deny",
            "default_outgoing": "allow",
            "default_forward": "deny",
            "allowed_ports": ["22/tcp", "80/tcp"],
            "denied_ports": ["23/tcp"],
            "logging": True,
        }
    )
    assert isinstance(result, GeneratedConfig)
    assert result.config_type == "ufw-firewall"
    assert result.platform == "linux"
    assert "DEFAULT_INPUT_POLICY=\"deny\"" in result.content
    assert "DEFAULT_OUTPUT_POLICY=\"allow\"" in result.content
    assert "22/tcp" in result.content
    assert "80/tcp" in result.content
    assert "deny 23/tcp" in result.content
    assert "logging=on" in result.content
    assert result.validation.valid is True


def test_ufw_validation_errors():
    gen = UFWGenerator()
    result = gen.validate("missing policies")
    assert result.valid is False
    assert len(result.errors) > 0


def test_ufw_diff():
    gen = UFWGenerator()
    with tempfile.NamedTemporaryFile(suffix=".conf", mode="w", delete=False) as f:
        f.write("OLD CONFIG\n")
        old_path = Path(f.name)
    try:
        new_config = gen.generate({"default_incoming": "deny", "default_outgoing": "allow"})
        diff = gen.diff(old_path, new_config)
        assert "OLD CONFIG" in diff
        assert "DEFAULT_INPUT_POLICY" in diff
    finally:
        old_path.unlink()


def test_ufw_backup_and_apply(tmp_path):
    gen = UFWGenerator()
    config = gen.generate({"default_incoming": "deny", "default_outgoing": "allow"})

    target = tmp_path / "ufw.conf"
    target.write_text("existing content\n")

    backup = gen.apply(target, config)
    assert backup is not None
    assert backup.is_file()
    assert target.read_bytes() == config.content.encode("utf-8")

    # Verify backup contains old content
    assert backup.read_text() == "existing content\n"


def test_ufw_apply_no_existing_file(tmp_path):
    gen = UFWGenerator()
    config = gen.generate({"default_incoming": "deny", "default_outgoing": "allow"})
    target = tmp_path / "new.conf"
    backup = gen.apply(target, config)
    assert backup is None  # no existing file to back up
    assert target.read_bytes() == config.content.encode("utf-8")


# ------------------------------------------------------------------ #
# Nftables Generator
# ------------------------------------------------------------------ #
def test_nftables_generate():
    gen = NftablesGenerator()
    result = gen.generate({"allowed_ports": ["22/tcp", "80/tcp", "53/udp"]})
    assert result.config_type == "nftables-firewall"
    assert result.platform == "linux"
    assert "table inet filter" in result.content
    assert "chain input" in result.content
    assert "tcp dport 22 accept" in result.content
    assert "tcp dport 80 accept" in result.content
    assert "udp dport 53 accept" in result.content
    assert result.validation.valid is True


def test_nftables_validation_errors():
    gen = NftablesGenerator()
    result = gen.validate("invalid config")
    assert result.valid is False


# ------------------------------------------------------------------ #
# Firewalld Generator
# ------------------------------------------------------------------ #
def test_firewalld_generate():
    gen = FirewalldGenerator()
    result = gen.generate({"zone": "public", "allowed_ports": ["443/tcp"]})
    assert result.config_type == "firewalld-firewall"
    assert result.platform == "linux"
    assert "<zone>" in result.content
    assert '<port port="443" protocol="tcp"/>' in result.content
    assert result.validation.valid is True


def test_firewalld_validation_errors():
    gen = FirewalldGenerator()
    result = gen.validate("no zone tags")
    assert result.valid is False


# ------------------------------------------------------------------ #
# Windows Firewall Generator
# ------------------------------------------------------------------ #
def test_windows_firewall_generate():
    gen = WindowsFirewallGenerator()
    result = gen.generate(
        {
            "default_incoming": "Block",
            "default_outgoing": "Allow",
            "rules": [
                {
                    "name": "Allow-SSH",
                    "direction": "Inbound",
                    "action": "Allow",
                    "protocol": "TCP",
                    "local_port": "22",
                    "remote_port": "any",
                }
            ],
        }
    )
    assert result.config_type == "windows-firewall"
    assert result.platform == "windows"
    assert "New-NetFirewallRule" in result.content
    assert "Allow-SSH" in result.content
    assert result.validation.valid is True


# ------------------------------------------------------------------ #
# SSH Config Generator
# ------------------------------------------------------------------ #
def test_ssh_client_config():
    gen = SSHConfigGenerator()
    result = gen.generate(
        {
            "mode": "client",
            "forward_agent": "no",
            "forward_x11": "no",
            "password_auth": "no",
            "pubkey_auth": "yes",
            "strict_host_key": "yes",
        }
    )
    assert result.config_type == "ssh-config"
    assert result.platform == "linux"
    assert "Host *" in result.content
    assert "PasswordAuthentication no" in result.content
    assert "PubkeyAuthentication yes" in result.content


def test_ssh_server_config():
    gen = SSHConfigGenerator()
    result = gen.generate(
        {
            "mode": "server",
            "port": 2222,
            "permit_root_login": "no",
            "password_auth": "no",
            "pubkey_auth": "yes",
            "x11_forwarding": "no",
            "max_auth_tries": 3,
        }
    )
    assert "Port 2222" in result.content
    assert "PermitRootLogin no" in result.content


def test_ssh_validation_warnings():
    gen = SSHConfigGenerator()
    result = gen.validate("some config without auth settings")
    assert result.valid is True
    assert len(result.warnings) > 0  # warnings about missing auth settings


# ------------------------------------------------------------------ #
# All generators: no shell operators in output
# ------------------------------------------------------------------ #
def test_generators_no_dangerous_content():
    """Generated configs should not contain shell injection vectors."""
    generators = [
        UFWGenerator(),
        NftablesGenerator(),
        FirewalldGenerator(),
        WindowsFirewallGenerator(),
        SSHConfigGenerator(),
    ]
    for gen in generators:
        result = gen.generate({})
        # No shell injection patterns
        assert "$(" not in result.content
        assert "`" not in result.content
        assert "; rm" not in result.content
        assert " | " not in result.content
        assert " & " not in result.content


# ------------------------------------------------------------------ #
# All generators: start without optional tools
# ------------------------------------------------------------------ #
def test_generators_work_without_optional_tools():
    """Configuration generators must work without nftables/ufw installed."""
    generators = [
        UFWGenerator(),
        NftablesGenerator(),
        FirewalldGenerator(),
        WindowsFirewallGenerator(),
        SSHConfigGenerator(),
    ]
    for gen in generators:
        result = gen.generate({})
        assert isinstance(result, GeneratedConfig)
        assert result.validation is not None

