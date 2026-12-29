"""Windows Event Log adapter for SENTINEL.

Reads recent events from a local channel or an exported ``.evtx`` file with
the built-in ``wevtutil``.  Only the query command is used; clearing and
configuring logs are not available here.
"""

from __future__ import annotations

import re
import xml.etree.ElementTree as ET

from sentinel.modules.adapters.base import AdapterField, BaseAdapter
from sentinel.modules.adapters.helpers import validate_existing_file, validate_no_option_prefix

MAX_EVENTS = 500
_LOGS = (
    "System",
    "Application",
    "Security",
    "Microsoft-Windows-PowerShell/Operational",
    "Microsoft-Windows-Windows Defender/Operational",
    "Microsoft-Windows-Windows Firewall With Advanced Security/Firewall",
)
_EVENT_RE = re.compile(r"<Event\b.*?</Event>", re.DOTALL)
_NS = "{http://schemas.microsoft.com/win/2004/08/events/event}"
# Windows event levels; 0 and 4 are informational.
_SEVERITY = {"1": "critical", "2": "high", "3": "warning"}


class WevtutilAdapter(BaseAdapter):
    """Adapter for ``wevtutil query-events``."""

    executable_name = "wevtutil"
    version = "1.0"
    capabilities = ["windows-event-log", "evtx", "read-only"]
    version_args = ()  # wevtutil has no version flag
    install_hint = "It is built into Windows and is not available on other systems."
    fields = (
        AdapterField("log_name", "Event log", "choice", choices=_LOGS, default="System",
                     help_text="Reading Security needs administrator rights"),
        AdapterField("evtx_file", "Exported .evtx file (optional)", "file",
                     help_text="Read this file instead of the live log"),
        AdapterField("max_events", "Newest events to read", "integer", default="50", minimum=1, maximum=MAX_EVENTS),
    )

    @property
    def display_name(self) -> str:
        return "Windows Event Log"

    @property
    def description(self) -> str:
        return "Read recent events from a Windows log or .evtx file (read-only)"

    def validate_config(self, config: dict) -> list[str]:
        errors: list[str] = []
        if config.get("evtx_file"):
            validate_existing_file(config["evtx_file"], "evtx_file", errors)
            validate_no_option_prefix(config["evtx_file"], "evtx_file", errors)
            if str(config["evtx_file"]).startswith("/"):
                errors.append("evtx_file must not begin with '/' (option injection)")
        elif config.get("log_name", "System") not in _LOGS:
            errors.append(f"log_name must be one of: {', '.join(_LOGS)}")
        try:
            if not 1 <= int(config.get("max_events", 50)) <= MAX_EVENTS:
                errors.append(f"max_events must be between 1 and {MAX_EVENTS}")
        except (TypeError, ValueError):
            errors.append("max_events must be an integer")
        return errors

    def build_arguments(self, config: dict) -> list[str]:
        options = [f"/c:{int(config.get('max_events', 50))}", "/rd:true", "/f:xml"]
        if config.get("evtx_file"):
            return [self.executable_name, "qe", str(config["evtx_file"]), "/lf:true", *options]
        log_name = config.get("log_name", "System")
        if log_name not in _LOGS:
            raise ValueError(f"Unsupported log: {log_name}")
        return [self.executable_name, "qe", log_name, *options]

    def parse_output(self, stdout: str, stderr: str) -> list[dict]:
        findings: list[dict] = []
        # Events are parsed one by one so a malformed record only loses itself.
        for match in _EVENT_RE.finditer(stdout):
            if len(findings) >= MAX_EVENTS:
                break
            try:
                system = ET.fromstring(match.group()).find(f"{_NS}System")
            except ET.ParseError:
                continue
            if system is None:
                continue
            provider = system.find(f"{_NS}Provider")
            created = system.find(f"{_NS}TimeCreated")
            name = provider.get("Name", "") if provider is not None else ""
            event_id = system.findtext(f"{_NS}EventID", "")
            findings.append(
                {
                    "category": "windows_event",
                    "severity": _SEVERITY.get(system.findtext(f"{_NS}Level", ""), "info"),
                    "confidence": "high",
                    "title": f"Event {event_id}: {name[:120]}",
                    "explanation": "Event read from the Windows log; full data is in the raw output.",
                    "observed_data": {
                        "event_id": event_id,
                        "provider": name[:200],
                        "channel": system.findtext(f"{_NS}Channel", "")[:200],
                        "computer": system.findtext(f"{_NS}Computer", "")[:200],
                        "timestamp": created.get("SystemTime") if created is not None else None,
                        "record_id": system.findtext(f"{_NS}EventRecordID"),
                    },
                }
            )
        return findings
