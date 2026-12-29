"""Syslog parser (RFC 3164 and RFC 5424).

Handles syslog exports from Linux sources such as auth.log, secure, syslog,
messages, and sshd logs.  Timestamps without a year are annotated as
ambiguous (the current year is not assumed).

RFC 3164:  <pri>timestamp hostname tag: message
RFC 5424:  <pri>VERSION timestamp hostname app-name procid msgid [structured-data] message
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Optional

from sentinel.core.parser_registry import BaseParser, ParseResult
from sentinel.models.event import NormalizedEvent
from sentinel.modules.logs.parsers import extract_ips, parse_timestamp

# RFC 5424: <pri>VERSION ISOTIMESTAMP HOSTNAME APP-NAME PROCID MSGID [SD] MSG
_RFC5424_RE = re.compile(
    r"^<(?P<pri>\d+)>(?P<version>\d+)\s+"
    r"(?P<timestamp>\S+)\s+(?P<hostname>\S+)\s+(?P<appname>\S+)\s+"
    r"(?P<procid>\S+)\s+(?P<msgid>\S+)\s+(?P<rest>.*)$"
)

# Files on disk (/var/log/auth.log) have no <pri> prefix; only network syslog does.
# RFC 3164: [<pri>]Mmm dd hh:mm:ss HOSTNAME TAG[pid]: message
_RFC3164_RE = re.compile(
    r"^(?:<(?P<pri>\d+)>)?(?P<month>\w{3})\s+(?P<day>\d{1,2})\s+(?P<time>\d{2}:\d{2}:\d{2})\s+"
    r"(?P<hostname>\S+)\s+(?P<tag>\S+?)(?:\[(?P<pid>\d+)\])?:\s*(?P<message>.*)$"
)


_USER_RE = re.compile(r"\b(?:for (?:invalid user )?|user[= ])(?P<user>[\w.@$-]+)")


def _message_fields(message: str) -> dict:
    """Return the IP addresses and user name mentioned in a syslog message."""
    ips = extract_ips(message)
    user = _USER_RE.search(message or "")
    return {
        "source_ip": ips[0] if ips else None,
        "destination_ip": ips[1] if len(ips) > 1 else None,
        "username": user.group("user") if user else None,
    }


class SyslogParser(BaseParser):
    name = "syslog"
    version = "1.0"
    supported_extensions = [".log", ".txt", ".gz"]
    # Common syslog filenames (used as a weak hint, never trusted alone).
    syslog_names = {"syslog", "messages", "auth.log", "secure", "cron", "maillog"}

    def detect(self, file_path: Path, peek: bytes) -> float:
        try:
            text = peek.decode("utf-8", errors="replace")
        except Exception:
            return 0.0

        # Try RFC 5424 first (more specific).
        if _RFC5424_RE.match(text.lstrip()):
            return 0.95
        # Try RFC 3164.
        if _RFC3164_RE.match(text.lstrip()):
            return 0.9
        # Filename hint (weak).
        if file_path.name.lower() in self.syslog_names:
            return 0.4
        return 0.0

    def parse(self, file_path: Path, cancel=None) -> ParseResult:
        events: list[NormalizedEvent] = []
        diagnostics: list[str] = []

        opener = self._opener(file_path)
        try:
            with opener(file_path, "rt", encoding="utf-8", errors="replace") as f:
                for line_number, line in enumerate(f, start=1):
                    if cancel and cancel():
                        break
                    stripped = line.rstrip("\n\r")
                    if not stripped.strip():
                        continue
                    event = self._parse_line(stripped, file_path, line_number)
                    if event is not None:
                        events.append(event)
                    else:
                        diagnostics.append(f"Line {line_number}: unrecognized syslog format")
        except OSError as exc:
            return ParseResult(
                parser_name=self.name,
                parser_version=self.version,
                format_detected="syslog",
                diagnostics=[f"Cannot read {file_path}: {exc}"],
            )
        except Exception as exc:  # pragma: no cover - defensive
            diagnostics.append(f"Unexpected error: {exc}")

        return ParseResult(
            events=events,
            parser_name=self.name,
            parser_version=self.version,
            format_detected="syslog",
            diagnostics=diagnostics,
        )

    # ------------------------------------------------------------------ #
    # Helpers
    # ------------------------------------------------------------------ #
    @staticmethod
    def _opener(file_path: Path):
        """Return ``gzip.open`` for .gz files, else the builtin ``open``."""
        if file_path.suffix.lower() == ".gz":
            import gzip

            return gzip.open
        return open

    def _parse_line(self, line: str, file_path: Path, line_number: int) -> Optional[NormalizedEvent]:
        m = _RFC5424_RE.match(line)
        if m:
            data = m.groupdict()
            timestamp = data["timestamp"]
            # RFC 5424 timestamps are ISO 8601; if they lack an offset, mark ambiguous.
            parsed_ts = parse_timestamp(timestamp)
            source_specific = {
                "priority": data["pri"],
                "version": data["version"],
                "appname": data["appname"],
                "procid": data["procid"],
                "msgid": data["msgid"],
            }
            rest = data["rest"]
            # Split structured-data from message if present.
            if rest.startswith("["):
                sd_end = rest.find("]")
                if sd_end >= 0:
                    source_specific["structured_data"] = rest[1:sd_end]
                    message = rest[sd_end + 1 :].lstrip()
                else:
                    message = rest
            else:
                message = rest
            return NormalizedEvent(
                timestamp=parsed_ts,
                hostname=data["hostname"] if data["hostname"] != "-" else None,
                source=data["appname"] if data["appname"] != "-" else None,
                event_id=data["msgid"] if data["msgid"] != "-" else None,
                message=message if message else None,
                **_message_fields(message),
                raw_event=data,
                source_file=str(file_path),
                parser_name=self.name,
                parser_version=self.version,
                line_number=line_number,
                source_specific=source_specific,
            )

        m = _RFC3164_RE.match(line)
        if m:
            data = m.groupdict()
            # RFC 3164 has no year; timestamp is ambiguous without one.
            ts_raw = f"{data['month']} {data['day']} {data['time']}"
            parsed_ts = parse_timestamp(ts_raw)
            source_specific = {
                "priority": data["pri"],
                "tag": data["tag"],
            }
            if data["pid"]:
                source_specific["pid"] = data["pid"]
            return NormalizedEvent(
                timestamp=parsed_ts,
                hostname=data["hostname"] if data["hostname"] != "-" else None,
                source=data["tag"],
                message=data["message"] if data["message"] else None,
                **_message_fields(data["message"]),
                raw_event=data,
                source_file=str(file_path),
                parser_name=self.name,
                parser_version=self.version,
                line_number=line_number,
                source_specific=source_specific,
            )

        return None

