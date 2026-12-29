"""readelf adapter for SENTINEL.

Reads the headers of a Linux ELF binary and reports its type, libraries, and
build-time hardening.  The binary is never executed.
"""

from __future__ import annotations

import re

from sentinel.modules.adapters.base import AdapterField, BaseAdapter
from sentinel.modules.adapters.helpers import validate_existing_file, validate_no_option_prefix

_HEADER_RE = re.compile(r"^\s*(Class|Type|Machine|Entry point address):\s*(.+?)\s*$", re.MULTILINE)
_NEEDED_RE = re.compile(r"\(NEEDED\).*\[(.+?)\]")
_STACK_RE = re.compile(r"^\s*GNU_STACK\s+(?:0x[0-9a-fA-F]+\s+){5}([RWE ]+?)\s+(?:0x)?[0-9a-fA-F]+\s*$", re.MULTILINE)
_BIND_NOW_RE = re.compile(r"\(BIND_NOW\)|\(FLAGS\).*BIND_NOW|\(FLAGS_1\).*\bNOW\b")


class ReadelfAdapter(BaseAdapter):
    """Adapter for GNU binutils ``readelf``."""

    executable_name = "readelf"
    version = "1.0"
    capabilities = ["elf-inspection", "hardening-check", "offline"]
    install_hint = "It is part of GNU binutils."
    fields = (AdapterField("target", "ELF binary", "file", required=True),)

    @property
    def description(self) -> str:
        return "Inspect a Linux binary's headers and hardening without running it (read-only)"

    def validate_config(self, config: dict) -> list[str]:
        errors: list[str] = []
        validate_existing_file(config.get("target"), "target", errors)
        validate_no_option_prefix(config.get("target"), "target", errors)
        return errors

    def build_arguments(self, config: dict) -> list[str]:
        # File header, program headers, dynamic section; one line per entry.
        return [self.executable_name, "-h", "-l", "-d", "-W", str(config["target"])]

    def parse_output(self, stdout: str, stderr: str) -> list[dict]:
        header: dict[str, str] = {}
        for key, value in _HEADER_RE.findall(stdout):
            header.setdefault(key.lower().replace(" ", "_"), value[:120])
        if "type" not in header:
            return []
        findings = [
            {
                "category": "elf_header",
                "severity": "info",
                "confidence": "high",
                "title": f"ELF file: {header['type']}",
                "explanation": "Read from the ELF headers; the file was not executed.",
                "observed_data": {**header, "libraries": _NEEDED_RE.findall(stdout)[:200]},
            }
        ]
        # Object files and core dumps have no meaningful hardening flags.
        if not header["type"].startswith(("EXEC", "DYN")):
            return findings

        stack = _STACK_RE.search(stdout)
        relro = "GNU_RELRO" in stdout
        hardening = {
            "position_independent": header["type"].startswith("DYN"),
            "non_executable_stack": None if stack is None else "E" not in stack.group(1),
            "relro": ("full" if _BIND_NOW_RE.search(stdout) else "partial") if relro else "none",
        }
        weak = [
            label
            for label, is_weak in (
                ("not position independent", not hardening["position_independent"]),
                ("executable stack", hardening["non_executable_stack"] is False),
                ("no RELRO", not relro),
            )
            if is_weak
        ]
        findings.append(
            {
                "category": "elf_hardening",
                "severity": "warning" if weak else "info",
                "confidence": "high",
                "title": f"ELF hardening: {', '.join(weak) if weak else 'no gaps found'}",
                "explanation": (
                    "Build-time protections recorded in the binary. "
                    "A missing protection makes exploitation easier; it is not a vulnerability by itself."
                ),
                "observed_data": hardening,
            }
        )
        return findings
