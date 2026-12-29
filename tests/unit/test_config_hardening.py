"""Tests for config-builder input validation, XML escaping, and rollback."""

from __future__ import annotations

from pathlib import Path
from unittest.mock import patch

import pytest

from sentinel.modules.config_builder.framework import GeneratedConfig, ValidationResult
from sentinel.modules.config_builder.linux_firewall import (
    FirewalldGenerator,
    NftablesGenerator,
    UFWGenerator,
)
from sentinel.modules.config_builder.validators import (
    validate_cidr_or_ip,
    validate_port_spec,
    validate_port_token,
    validate_powershell_display_name,
    validate_zone,
)
from sentinel.modules.config_builder.windows_firewall import WindowsFirewallGenerator


def test_validators_accept_safe_values():
    assert validate_zone("public") is None
    assert validate_port_spec("22/tcp") is None
    assert validate_port_spec("1000:2000/udp") is None
    assert validate_port_token("any", allow_any=True) is None
    assert validate_port_token("443") is None
    assert validate_powershell_display_name("Allow SSH") is None
    assert validate_cidr_or_ip("192.0.2.0/24") is None
    assert validate_cidr_or_ip("2001:db8::1") is None


def test_validators_reject_injection_and_malformed_values():
    assert validate_zone("public</short><evil/>")
    assert validate_zone("..")
    assert validate_port_spec("80; rm -rf /")
    assert validate_port_spec("70000/tcp")
    assert validate_port_spec("2000:1000")
    assert validate_port_token("22/tcp")
    assert validate_powershell_display_name('Bad"; Invoke-Expression "calc')
    assert validate_powershell_display_name("Bad`$(whoami)")
    assert validate_cidr_or_ip("192.0.2.0/24; rm")
    assert validate_cidr_or_ip("not-an-ip")


def test_firewalld_escapes_xml_and_rejects_invalid_inputs():
    gen = FirewalldGenerator()
    generated = gen.generate({
        "zone": '<evil zone="x">',
        "allowed_ports": ["22/tcp", "443/tcp\" onfail=\"yes", "99999/tcp"],
    })
    assert generated.validation.valid is False
    assert len(generated.validation.errors) >= 3
    assert "<evil" not in generated.content
    assert "&lt;evil" in generated.content
    assert "onfail" not in generated.content
    # Generated XML must still be well-formed.
    assert gen.validate(generated.content).valid is True


def test_nftables_and_ufw_reject_invalid_ports():
    nft = NftablesGenerator().generate({"allowed_ports": ["22/tcp", "80; bad"]})
    assert nft.validation.valid is False
    assert "80; bad" not in nft.content
    assert "tcp dport 22 accept" in nft.content

    ufw = UFWGenerator().generate({"allowed_ports": ["22/tcp"], "denied_ports": ["23/evil"]})
    assert ufw.validation.valid is False
    assert "deny 23/evil" not in ufw.content


def test_windows_firewall_rejects_powershell_injection():
    gen = WindowsFirewallGenerator()
    generated = gen.generate({
        "rules": [{
            "name": 'Allow"; Remove-Item C:\\',
            "direction": "Inbound",
            "action": "Allow",
            "protocol": "TCP",
            "local_port": "22; calc",
            "remote_port": "any",
            "remote_address": "198.51.100.0/24; drop",
        }],
    })
    assert generated.validation.valid is False
    assert "Remove-Item" not in generated.content
    assert "calc" not in generated.content
    assert "198.51.100.0/24; drop" not in generated.content
    assert 'New-NetFirewallRule -DisplayName "SENTINEL-Rule"' in generated.content


def test_windows_firewall_emits_validated_cidr():
    generated = WindowsFirewallGenerator().generate({
        "rules": [{
            "name": "Allow SSH from admin net",
            "direction": "Inbound",
            "action": "Allow",
            "protocol": "TCP",
            "local_port": "22",
            "remote_address": "198.51.100.0/24",
        }],
    })
    assert generated.validation.valid is True
    assert '-RemoteAddress "198.51.100.0/24"' in generated.content


def test_rollback_restores_backup_and_preserves_current_state(tmp_path):
    gen = UFWGenerator()
    target = tmp_path / "ufw.conf"
    target.write_text("ORIGINAL\n")
    backup = gen.backup(target)
    assert backup is not None

    gen.apply(target, gen.generate({"allowed_ports": ["22/tcp"]}))
    assert "DEFAULT_INPUT_POLICY" in target.read_text()

    gen.rollback(backup, target)
    assert target.read_text() == "ORIGINAL\n"
    # Current (modified) state was preserved as a new backup before restoration.
    safety = [p for p in tmp_path.glob("ufw.conf.sentinel-backup-*") if p != backup]
    assert any("DEFAULT_INPUT_POLICY" in p.read_text() for p in safety)


def test_rollback_rejects_unsafe_paths(tmp_path):
    gen = UFWGenerator()
    target = tmp_path / "ufw.conf"
    target.write_text("ORIGINAL\n")
    backup = gen.backup(target)
    assert backup is not None
    other_dir = tmp_path / "other"
    other_dir.mkdir()
    fake_backup = other_dir / "ufw.conf.sentinel-backup-1"
    fake_backup.write_text("EVIL\n")

    with pytest.raises(ValueError, match="same directory"):
        gen.rollback(fake_backup, target)
    random_file = other_dir / "random.txt"
    random_file.write_text("NOT A BACKUP\n")
    with pytest.raises(ValueError, match="not a SENTINEL backup"):
        gen.rollback(random_file, target.with_name("random.txt"))
    with pytest.raises(FileNotFoundError):
        gen.rollback(tmp_path / "missing.sentinel-backup-1", target)


def test_config_builder_panel_rollback_action(qapp, tmp_path):
    from sentinel.gui.config_builder_panel import ConfigBuilderPanel

    panel = ConfigBuilderPanel()
    try:
        target = tmp_path / "firewalld.xml"
        target.write_text("ORIGINAL\n")
        backup = panel._generators["firewalld"].backup(target)
        assert backup is not None
        panel._generators["firewalld"].apply(
            target, panel._generators["firewalld"].generate({"zone": "public"})
        )
        assert "ORIGINAL" not in target.read_text()

        with patch(
            "sentinel.gui.config_builder_panel.QFileDialog.getOpenFileName",
            return_value=(str(backup), ""),
        ), patch(
            "sentinel.gui.config_builder_panel.QMessageBox.warning",
            return_value=__import__("PySide6.QtWidgets", fromlist=["QMessageBox"]).QMessageBox.Yes,
        ):
            panel._rollback_dialog()
        assert target.read_text() == "ORIGINAL\n"
        assert "Rolled back" in panel.banner.text_label.text()
    finally:
        panel.close()
        panel.deleteLater()
        qapp.processEvents()
