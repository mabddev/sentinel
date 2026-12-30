"""Reads the Linux audit log, ``/var/log/audit/audit.log``."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Optional

from sentinel.core.parser_registry import LineParser, share_of_lines
from sentinel.models.event import NormalizedEvent
from sentinel.modules.logs.parsers import epoch_timestamp, extract_ips

_LINE_RE = re.compile(r"^(?:node=(?P<node>\S+) )?type=(?P<type>\S+) msg=audit\((?P<time>\d+\.\d+):(?P<serial>\d+)\):\s*(?P<rest>.*)$")
_FIELD_RE = re.compile(r"""([\w-]+)=("[^"]*"|'[^']*'|[^\s'"]+)""")
_HEX_FIELDS = {"proctitle", "acct", "exe", "comm", "cwd", "name", "cmd"}
_NOBODY = {"", "?", "unset", "4294967295", "(null)"}


def _decode(value: str) -> str:
    """Undo the hexadecimal form that audit uses for text with spaces."""
    if len(value) >= 2 and len(value) % 2 == 0 and re.fullmatch(r"[0-9A-F]+", value):
        return bytes.fromhex(value).replace(b"\0", b" ").decode("utf-8", "replace").strip()
    return value


def _fields(text: str) -> dict[str, str]:
    found: dict[str, str] = {}
    for key, value in _FIELD_RE.findall(text.replace("\x1d", " ")):
        if value.startswith("'"):  # programs put their own fields inside msg='...'
            found.update(_fields(value[1:-1]))
        elif value.startswith('"'):
            found[key] = value[1:-1]
        else:
            found[key] = _decode(value) if key in _HEX_FIELDS or re.fullmatch(r"a\d+(?:\[\d+\])?", key) else value
    return found


class AuditParser(LineParser):
    name = "linux.audit"
    version = "1.0"

    def detect(self, file_path: Path, peek: bytes) -> float:
        return 0.95 if share_of_lines(peek, _LINE_RE) >= 0.5 else 0.0

    def parse_line(self, line: str, file_path: Path, line_number: int) -> Optional[NormalizedEvent]:
        match = _LINE_RE.match(line.strip())
        if not match:
            return None
        kind, fields = match["type"], _fields(match["rest"])
        user = next((fields[k] for k in ("acct", "AUID", "UID") if fields.get(k, "") not in _NOBODY), None)
        address = next(iter(extract_ips(fields.get("addr", ""))), None)
        message = match["rest"].replace("\x1d", " ")
        if kind == "EXECVE":
            arguments = sorted((int(k[1:]), v) for k, v in fields.items() if re.fullmatch(r"a\d+", k))
            message = " ".join(v for _n, v in arguments)
        elif kind == "PROCTITLE":
            message = fields.get("proctitle", message)
        elif address and user and (kind, fields.get("res")) in (("USER_AUTH", "failed"), ("USER_LOGIN", "success")):
            message = f"{'Failed' if kind == 'USER_AUTH' else 'Accepted'} login for {user} from {address} ({fields.get('exe', '')})"
        return NormalizedEvent(
            timestamp=epoch_timestamp(match["time"]),
            platform="linux",
            source="audit",
            event_type=kind.lower(),
            event_id=match["serial"],
            source_ip=address,
            username=user,
            hostname=match["node"],
            message=message,
            raw_event={"line": line.strip()},
            source_file=str(file_path),
            parser_name=self.name,
            parser_version=self.version,
            line_number=line_number,
            source_specific={"audit_type": kind, **{k: fields[k] for k in ("exe", "comm", "key", "res", "op", "syscall", "terminal", "name") if k in fields}},
        )
