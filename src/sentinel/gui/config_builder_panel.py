"""Configuration Builder GUI panel for SENTINEL.

Implements the safe-by-default workflow from specification section 12.2:
1. Choose target generator (UFW, nftables, firewalld, Windows Firewall, SSH)
2. Edit values via validated controls
3. Generate preview + inspect syntax validation
4. Compute unified diff against an existing file
5. Export safely to a chosen path
6. Optionally apply with automatic backup behind explicit confirmation
"""

from __future__ import annotations

from pathlib import Path
from typing import Optional

from PySide6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QFileDialog,
    QFormLayout,
    QGroupBox,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QMessageBox,
    QPlainTextEdit,
    QPushButton,
    QSpinBox,
    QStackedWidget,
    QTabWidget,
    QVBoxLayout,
    QWidget,
)

from sentinel.gui.theme import make_mono_font
from sentinel.gui.widgets import NoticeBanner, PageHeader
from sentinel.modules.config_builder.framework import ConfigGenerator, GeneratedConfig
from sentinel.modules.config_builder.linux_firewall import (
    FirewalldGenerator,
    NftablesGenerator,
    UFWGenerator,
)
from sentinel.modules.config_builder.ssh_config import SSHConfigGenerator
from sentinel.modules.config_builder.windows_firewall import WindowsFirewallGenerator


class ConfigBuilderPanel(QWidget):
    """GUI workflow for generating, validating, diffing, exporting, and applying configs."""

    def __init__(self, parent=None):
        super().__init__(parent)
        self._generators: dict[str, ConfigGenerator] = {
            "ufw": UFWGenerator(),
            "nftables": NftablesGenerator(),
            "firewalld": FirewalldGenerator(),
            "windows": WindowsFirewallGenerator(),
            "ssh": SSHConfigGenerator(),
        }
        self._last_generated: Optional[GeneratedConfig] = None
        self._last_backup: Optional[Path] = None
        self._setup_ui()

    def _setup_ui(self) -> None:
        root = QVBoxLayout(self)
        root.setContentsMargins(20, 18, 20, 16)
        root.setSpacing(10)

        header = PageHeader(
            "Configuration Builder",
            "Generate, validate, diff, export, and safely apply firewall and OpenSSH configurations.",
        )
        self.target_combo = QComboBox()
        self.target_combo.addItem("Linux — UFW firewall", "ufw")
        self.target_combo.addItem("Linux — nftables firewall", "nftables")
        self.target_combo.addItem("Linux — firewalld zone", "firewalld")
        self.target_combo.addItem("Windows — Defender Firewall (PowerShell)", "windows")
        self.target_combo.addItem("Cross-platform — OpenSSH", "ssh")
        self.target_combo.currentIndexChanged.connect(self._on_target_changed)
        header.add_action(self.target_combo)
        root.addWidget(header)

        self.banner = NoticeBanner(
            "No system files are modified when generating or exporting. "
            "Applying a configuration always creates a timestamped backup and requires confirmation.",
            kind="info",
        )
        root.addWidget(self.banner)

        # --- Per-generator form stack -------------------------------- #
        form_group = QGroupBox("Parameters")
        form_group_layout = QVBoxLayout(form_group)
        self.form_stack = QStackedWidget()
        self._build_ufw_form()
        self._build_nftables_form()
        self._build_firewalld_form()
        self._build_windows_form()
        self._build_ssh_form()
        form_group_layout.addWidget(self.form_stack)

        # Generate button row
        gen_row = QHBoxLayout()
        self.validation_label = QLabel("No preview generated yet.")
        self.validation_label.setObjectName("pageSubtitle")
        gen_row.addWidget(self.validation_label)
        gen_row.addStretch(1)
        self.preview_btn = QPushButton("Generate preview")
        self.preview_btn.setObjectName("primaryButton")
        self.preview_btn.clicked.connect(self.generate_preview)
        gen_row.addWidget(self.preview_btn)
        form_group_layout.addLayout(gen_row)
        root.addWidget(form_group)

        # --- Output tabs: Preview | Diff ----------------------------- #
        self.tabs = QTabWidget()

        self.preview_edit = QPlainTextEdit()
        self.preview_edit.setReadOnly(True)
        self.preview_edit.setFont(make_mono_font())
        self.preview_edit.setPlaceholderText("Generated configuration preview will appear here.")
        self.tabs.addTab(self.preview_edit, "Preview")

        diff_tab = QWidget()
        diff_layout = QVBoxLayout(diff_tab)
        diff_layout.setContentsMargins(8, 8, 8, 8)
        diff_bar = QHBoxLayout()
        self.existing_path_edit = QLineEdit()
        self.existing_path_edit.setPlaceholderText("Select an existing configuration file to compare against…")
        browse_diff = QPushButton("Browse…")
        browse_diff.clicked.connect(self._browse_existing)
        self.diff_btn = QPushButton("Compute diff")
        self.diff_btn.clicked.connect(self.compute_diff)
        diff_bar.addWidget(self.existing_path_edit, stretch=1)
        diff_bar.addWidget(browse_diff)
        diff_bar.addWidget(self.diff_btn)
        diff_layout.addLayout(diff_bar)

        self.diff_edit = QPlainTextEdit()
        self.diff_edit.setReadOnly(True)
        self.diff_edit.setFont(make_mono_font())
        self.diff_edit.setPlaceholderText("Unified diff will appear here.")
        diff_layout.addWidget(self.diff_edit, stretch=1)
        self.tabs.addTab(diff_tab, "Diff against existing")

        root.addWidget(self.tabs, stretch=1)

        # --- Export / Apply actions ---------------------------------- #
        action_row = QHBoxLayout()
        action_row.addStretch(1)
        self.export_btn = QPushButton("Export file…")
        self.export_btn.setEnabled(False)
        self.export_btn.clicked.connect(self._export_dialog)

        self.apply_btn = QPushButton("Apply with backup…")
        self.apply_btn.setObjectName("dangerButton")
        self.apply_btn.setEnabled(False)
        self.apply_btn.clicked.connect(self._apply_dialog)

        self.rollback_btn = QPushButton("Rollback backup…")
        self.rollback_btn.clicked.connect(self._rollback_dialog)

        action_row.addWidget(self.rollback_btn)
        action_row.addWidget(self.export_btn)
        action_row.addWidget(self.apply_btn)
        root.addLayout(action_row)

    # ------------------------------------------------------------------ #
    # Forms
    # ------------------------------------------------------------------ #
    def _build_ufw_form(self) -> None:
        w = QWidget()
        f = QFormLayout(w)
        self.ufw_in = QComboBox()
        self.ufw_in.addItems(["deny", "allow", "reject"])
        self.ufw_out = QComboBox()
        self.ufw_out.addItems(["allow", "deny"])
        self.ufw_fwd = QComboBox()
        self.ufw_fwd.addItems(["deny", "allow"])
        self.ufw_allow = QLineEdit("22/tcp, 80/tcp, 443/tcp")
        self.ufw_deny = QLineEdit()
        self.ufw_deny.setPlaceholderText("e.g. 23/tcp")
        self.ufw_logging = QCheckBox("Enable firewall logging")
        self.ufw_logging.setChecked(True)
        f.addRow("Default incoming:", self.ufw_in)
        f.addRow("Default outgoing:", self.ufw_out)
        f.addRow("Default forward:", self.ufw_fwd)
        f.addRow("Allowed ports (comma-separated):", self.ufw_allow)
        f.addRow("Denied ports (comma-separated):", self.ufw_deny)
        f.addRow(self.ufw_logging)
        self.form_stack.addWidget(w)

    def _build_nftables_form(self) -> None:
        w = QWidget()
        f = QFormLayout(w)
        self.nft_allow = QLineEdit("22/tcp, 80/tcp, 443/tcp")
        f.addRow("Allowed ports (e.g. 22/tcp, 53/udp):", self.nft_allow)
        self.form_stack.addWidget(w)

    def _build_firewalld_form(self) -> None:
        w = QWidget()
        f = QFormLayout(w)
        self.fwd_zone = QLineEdit("public")
        self.fwd_allow = QLineEdit("22/tcp, 443/tcp")
        f.addRow("Zone name:", self.fwd_zone)
        f.addRow("Allowed ports (comma-separated):", self.fwd_allow)
        self.form_stack.addWidget(w)

    def _build_windows_form(self) -> None:
        w = QWidget()
        f = QFormLayout(w)
        self.win_in = QComboBox()
        self.win_in.addItems(["Block", "Allow"])
        self.win_out = QComboBox()
        self.win_out.addItems(["Allow", "Block"])
        self.win_rule_name = QLineEdit("SENTINEL-Allow-SSH")
        self.win_dir = QComboBox()
        self.win_dir.addItems(["Inbound", "Outbound"])
        self.win_action = QComboBox()
        self.win_action.addItems(["Block", "Allow"])
        self.win_proto = QComboBox()
        self.win_proto.addItems(["TCP", "UDP"])
        self.win_lport = QLineEdit("22")
        f.addRow("Default inbound:", self.win_in)
        f.addRow("Default outbound:", self.win_out)
        f.addRow("Rule display name:", self.win_rule_name)
        f.addRow("Direction / Action / Protocol:", self._hbox(self.win_dir, self.win_action, self.win_proto))
        f.addRow("Local port:", self.win_lport)
        self.form_stack.addWidget(w)

    def _build_ssh_form(self) -> None:
        w = QWidget()
        f = QFormLayout(w)
        self.ssh_mode = QComboBox()
        self.ssh_mode.addItems(["client", "server"])
        self.ssh_port = QSpinBox()
        self.ssh_port.setRange(1, 65535)
        self.ssh_port.setValue(22)
        self.ssh_root = QComboBox()
        self.ssh_root.addItems(["no", "prohibit-password", "yes"])
        self.ssh_pw = QComboBox()
        self.ssh_pw.addItems(["no", "yes"])
        self.ssh_pk = QComboBox()
        self.ssh_pk.addItems(["yes", "no"])
        self.ssh_x11 = QComboBox()
        self.ssh_x11.addItems(["no", "yes"])
        self.ssh_tries = QSpinBox()
        self.ssh_tries.setRange(1, 20)
        self.ssh_tries.setValue(3)
        f.addRow("Mode:", self.ssh_mode)
        f.addRow("Server port:", self.ssh_port)
        f.addRow("PermitRootLogin:", self.ssh_root)
        f.addRow("PasswordAuthentication:", self.ssh_pw)
        f.addRow("PubkeyAuthentication:", self.ssh_pk)
        f.addRow("X11 / ForwardX11:", self.ssh_x11)
        f.addRow("MaxAuthTries:", self.ssh_tries)
        self.form_stack.addWidget(w)

    @staticmethod
    def _hbox(*widgets) -> QWidget:
        box = QWidget()
        lay = QHBoxLayout(box)
        lay.setContentsMargins(0, 0, 0, 0)
        for w in widgets:
            lay.addWidget(w)
        return box

    def _on_target_changed(self, index: int) -> None:
        self.form_stack.setCurrentIndex(index)
        self._last_generated = None
        self.export_btn.setEnabled(False)
        self.apply_btn.setEnabled(False)
        self.preview_edit.clear()
        self.diff_edit.clear()
        self.validation_label.setText("No preview generated yet.")

    @staticmethod
    def _split_ports(text: str) -> list[str]:
        return [p.strip() for p in text.split(",") if p.strip()]

    def _collect_values(self, key: str) -> dict:
        if key == "ufw":
            return {
                "default_incoming": self.ufw_in.currentText(),
                "default_outgoing": self.ufw_out.currentText(),
                "default_forward": self.ufw_fwd.currentText(),
                "allowed_ports": self._split_ports(self.ufw_allow.text()),
                "denied_ports": self._split_ports(self.ufw_deny.text()),
                "logging": self.ufw_logging.isChecked(),
            }
        if key == "nftables":
            return {"allowed_ports": self._split_ports(self.nft_allow.text())}
        if key == "firewalld":
            return {
                "zone": self.fwd_zone.text().strip() or "public",
                "allowed_ports": self._split_ports(self.fwd_allow.text()),
            }
        if key == "windows":
            return {
                "default_incoming": self.win_in.currentText(),
                "default_outgoing": self.win_out.currentText(),
                "rules": [
                    {
                        "name": self.win_rule_name.text().strip() or "SENTINEL-Rule",
                        "direction": self.win_dir.currentText(),
                        "action": self.win_action.currentText(),
                        "protocol": self.win_proto.currentText(),
                        "local_port": self.win_lport.text().strip() or "any",
                        "remote_port": "any",
                    }
                ],
            }
        return {
            "mode": self.ssh_mode.currentText(),
            "port": self.ssh_port.value(),
            "permit_root_login": self.ssh_root.currentText(),
            "password_auth": self.ssh_pw.currentText(),
            "pubkey_auth": self.ssh_pk.currentText(),
            "forward_x11": self.ssh_x11.currentText(),
            "x11_forwarding": self.ssh_x11.currentText(),
            "max_auth_tries": self.ssh_tries.value(),
        }

    # ------------------------------------------------------------------ #
    # Actions
    # ------------------------------------------------------------------ #
    def generate_preview(self) -> GeneratedConfig:
        key = self.target_combo.currentData()
        gen = self._generators[key]
        generated = gen.generate(self._collect_values(key))
        self._last_generated = generated
        self.preview_edit.setPlainText(generated.content)
        self.tabs.setCurrentIndex(0)

        vr = generated.validation
        if vr.valid:
            warn_text = f" ({len(vr.warnings)} warning(s): {'; '.join(vr.warnings)})" if vr.warnings else ""
            self.validation_label.setText(f"Validation: VALID{warn_text}")
            self.banner.set_notice(f"Preview generated ({generated.config_type}). Validation passed.{warn_text}", kind="ok" if not vr.warnings else "warn")
        else:
            err_text = "; ".join(vr.errors)
            self.validation_label.setText(f"Validation: INVALID — {err_text}")
            self.banner.set_notice(f"Validation failed: {err_text}", kind="danger")

        self.export_btn.setEnabled(True)
        self.apply_btn.setEnabled(vr.valid)
        return generated

    def _browse_existing(self) -> None:
        path, _ = QFileDialog.getOpenFileName(self, "Select existing configuration file", "", "All files (*)")
        if path:
            self.existing_path_edit.setText(path)

    def compute_diff(self) -> str:
        if self._last_generated is None:
            self.generate_preview()
        key = self.target_combo.currentData()
        gen = self._generators[key]
        raw = self.existing_path_edit.text().strip()
        existing = Path(raw) if raw else None
        diff_text = gen.diff(existing, self._last_generated)
        self.diff_edit.setPlainText(diff_text or "(no differences)")
        self.tabs.setCurrentIndex(1)
        return diff_text

    def _export_dialog(self) -> None:
        if self._last_generated is None:
            return
        path, _ = QFileDialog.getSaveFileName(self, "Export generated configuration", "", "All files (*)")
        if not path:
            return
        Path(path).write_text(self._last_generated.content, encoding="utf-8")
        self.banner.set_notice(f"Exported configuration to {path}.", kind="ok")

    def _apply_dialog(self) -> None:
        if self._last_generated is None or not self._last_generated.validation.valid:
            return
        path, _ = QFileDialog.getSaveFileName(
            self,
            "Select target file to apply configuration (backup created first)",
            self.existing_path_edit.text().strip(),
            "All files (*)",
        )
        if not path:
            return
        target = Path(path)
        reply = QMessageBox.warning(
            self,
            "Confirm configuration change",
            f"Write generated {self._last_generated.config_type} configuration to:\n\n{target}\n\n"
            "An existing file will be backed up first with a .sentinel-backup-* suffix.\n"
            "Do you want to proceed?",
            QMessageBox.Yes | QMessageBox.No,
            QMessageBox.No,
        )
        if reply != QMessageBox.Yes:
            return
        key = self.target_combo.currentData()
        gen = self._generators[key]
        try:
            backup = gen.apply(target, self._last_generated)
            if backup:
                self._last_backup = backup
                self.existing_path_edit.setText(str(target))
                self.banner.set_notice(f"Applied to {target}. Backup saved at {backup}.", kind="ok")
            else:
                self._last_backup = None
                self.existing_path_edit.setText(str(target))
                self.banner.set_notice(f"Applied to {target} (no previous file existed).", kind="ok")
        except Exception as exc:
            self.banner.set_notice(f"Failed to apply configuration: {exc}", kind="danger")

    def _rollback_dialog(self) -> None:
        default_backup = str(self._last_backup) if self._last_backup else ""
        backup_str, _ = QFileDialog.getOpenFileName(
            self,
            "Select SENTINEL backup file to restore",
            default_backup,
            "SENTINEL backups (*.sentinel-backup-*);;All files (*)",
        )
        if not backup_str:
            return
        backup = Path(backup_str)
        # Strip the trailing .sentinel-backup-<timestamp> suffix to derive target.
        marker = ".sentinel-backup-"
        target = backup.with_name(backup.name.split(marker)[0]) if marker in backup.name else backup

        reply = QMessageBox.warning(
            self,
            "Confirm configuration rollback",
            f"Restore backup:\n  {backup}\n\nto target:\n  {target}\n\n"
            "The current target file will be backed up before restoration. Proceed?",
            QMessageBox.Yes | QMessageBox.No,
            QMessageBox.No,
        )
        if reply != QMessageBox.Yes:
            return
        key = self.target_combo.currentData()
        try:
            self._generators[key].rollback(backup, target)
            self.banner.set_notice(f"Rolled back {target} from {backup.name}.", kind="ok")
        except Exception as exc:
            self.banner.set_notice(f"Rollback failed: {exc}", kind="danger")
