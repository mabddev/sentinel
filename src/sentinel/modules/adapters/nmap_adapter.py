"""Nmap adapter for SENTINEL.

Wraps an installed Nmap executable for network discovery and port scanning.

Per project specification section 11 safety requirements:
- Shows target, scope, and action before launching
- Requires explicit authorization and defined scope for active testing
- Does not provide stealth, evasion, or unauthorized access workflows
"""

from __future__ import annotations

from typing import Optional

from sentinel.core.logging import get_logger
from sentinel.modules.adapters.base import AdapterField, AdapterResult, AdapterStatus, BaseAdapter

log = get_logger(__name__)


class NmapAdapter(BaseAdapter):
    """Adapter for the Nmap network scanner."""

    executable_name = "nmap"
    version = "1.0"
    capabilities = ["port-scan", "host-discovery", "service-detection"]
    requires_authorization = True
    fields = (
        AdapterField("target", "Target host / CIDR", "text", placeholder="192.0.2.10", required=True),
        AdapterField("scope", "Authorized scope", "text", placeholder="owned-assets / local-network", required=True),
        AdapterField("ports", "Ports (optional)", "text", placeholder="22,80,443"),
        AdapterField("timing", "Timing template (0-5)", "integer", default="3", minimum=0, maximum=5),
    )

    def validate_config(self, config: dict) -> list[str]:
        errors: list[str] = []
        target = config.get("target")
        if not target:
            errors.append("target is required")
        if not config.get("authorized"):
            errors.append("Nmap scanning requires explicit authorization (authorized=true)")
        if not config.get("scope"):
            errors.append("scope must be defined (e.g. 'local-network', 'owned-assets')")
        target = str(target or "")
        if target.startswith("-"):
            errors.append("target must not begin with '-' (option injection)")
        scan_type = config.get("scan_type", "-sT")
        if scan_type not in {"-sT", "-sV", "-sn"}:
            errors.append("unsupported scan_type (allowed: -sT, -sV, -sn)")
        ports = str(config.get("ports") or "")
        if ports and not all(c.isdigit() or c in ",-" for c in ports):
            errors.append("ports must contain only digits, commas, and hyphens")
        return errors

    def build_arguments(self, config: dict) -> list[str]:
        """Build Nmap argument list.  Never uses shell interpolation."""
        argv = [self.executable_name]

        # Only non-evasive scan types are permitted.
        argv.append(config.get("scan_type", "-sT"))

        # Port specification
        if config.get("ports"):
            argv.extend(["-p", str(config["ports"])])

        # Timing template (bounded 0-5)
        timing = max(0, min(5, int(config.get("timing", 3))))
        argv.extend(["-T", str(timing)])

        # Normal output to stdout only (no XML to stdout mixed with text)
        argv.extend(["-oN", "-"])

        # Target (must be last)
        argv.append(config["target"])
        return argv

    def parse_output(self, stdout: str, stderr: str) -> list[dict]:
        """Parse Nmap output into findings."""
        findings: list[dict] = []
        # Very basic parsing — extract host/port lines from normal output.
        for line in stdout.splitlines():
            line = line.strip()
            if "/tcp" in line or "/udp" in line:
                parts = line.split()
                if len(parts) >= 3:
                    port_proto = parts[0]
                    state = parts[1]
                    service = parts[2] if len(parts) > 2 else "unknown"
                    findings.append(
                        {
                            "category": "port_scan",
                            "severity": "info",
                            "confidence": "high",
                            "title": f"Open port: {port_proto}",
                            "explanation": f"Port {port_proto} is {state} running {service}",
                            "observed_data": {
                                "port_protocol": port_proto,
                                "state": state,
                                "service": service,
                            },
                        }
                    )
        return findings


def build_nmap_result(
    adapter: NmapAdapter,
    config: dict,
    *,
    timeout: Optional[float] = None,
    cancel=None,
) -> AdapterResult:
    """Convenience: run Nmap with authorization check."""
    if not config.get("authorized"):
        return AdapterResult(
            adapter_name=adapter.executable_name,
            command=[],
            status=AdapterStatus.FAILED,
            error="Nmap scanning requires explicit authorization (set authorized=true)",
        )
    return adapter.run(config, timeout=timeout, cancel=cancel)

