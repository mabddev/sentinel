"""Reads the binary login records of Linux: ``wtmp`` (logins) and ``btmp`` (failed logins)."""

from __future__ import annotations

import ipaddress
import struct
from pathlib import Path
from typing import Iterator, Optional

from sentinel.core.parser_registry import BaseParser, ParseResult
from sentinel.models.event import NormalizedEvent
from sentinel.modules.logs.parsers import epoch_timestamp

# Fields: type, process, terminal, id, user, host, exit status (2), session, seconds, microseconds, address
_LAYOUTS = tuple(struct.Struct(f) for f in ("<h2xi32s4s32s256s2hi2i16s20x", "<h2xi32s4s32s256s2h4xq2q16s24x"))  # PC, and 64-bit ARM
_BOOT, _LOGIN, _USER, _END = 2, 6, 7, 8


def _plausible(record: tuple) -> bool:
    return 0 <= record[0] <= 9 and (record[9] == 0 or 946684800 < record[9] < 4102444800)


def _text(value: bytes) -> str:
    return value.split(b"\0")[0].decode("utf-8", "replace")


def record_layout(data: bytes) -> Optional[struct.Struct]:
    """Return the layout that fits the first records in ``data``."""
    for layout in _LAYOUTS:
        whole = len(data) // layout.size
        records = [layout.unpack_from(data, n * layout.size) for n in range(whole)]
        if records and all(map(_plausible, records)) and any(r[9] for r in records):
            return layout
    return None


class LoginRecordParser(BaseParser):
    name = "linux.logins"
    version = "1.0"

    def detect(self, file_path: Path, peek: bytes) -> float:
        named = any(name in file_path.name for name in ("wtmp", "btmp", "utmp"))
        return (0.95 if named else 0.6) if b"\0" in peek and record_layout(peek) else 0.0

    def iter_events(self, file_path: Path, result: ParseResult, cancel=None) -> Iterator[NormalizedEvent]:
        from sentinel.modules.logs.parsers import open_bytes

        try:
            with open_bytes(file_path) as f:
                data = f.read(4096)
                layout = record_layout(data)
                if layout is None:
                    result.note("The login records have an unknown layout.")
                    return
                number = 0
                while data and not (cancel and cancel()):
                    whole = len(data) // layout.size * layout.size
                    for event in self.parse_records(data[:whole], layout, file_path):
                        number += 1
                        event.record_offset = number
                        yield event
                    rest, more = data[whole:], f.read(layout.size * 1000)
                    if rest and not more:
                        result.note("The last login record is cut off.")
                    data = rest + more if more else b""
        except (OSError, EOFError) as exc:
            result.note(f"Cannot read {file_path}: {exc}")

    def parse_records(self, data: bytes, layout: struct.Struct, file_path: Path) -> Iterator[NormalizedEvent]:
        failed = "btmp" in file_path.name  # also a copy, such as var_log_btmp
        for record in layout.iter_unpack(data):
            kind, process, line, _id, user, host, _e1, _e2, _session, seconds, _micro, address = record
            user, host, terminal = _text(user), _text(host), _text(line)
            ip = _address(host, address)
            if failed:
                what, message = "login_failed", f"Failed login for {user or '(empty)'} from {ip or host or 'this computer'}"
            elif kind == _USER:
                what, message = "login", f"Accepted login for {user} from {ip or host or 'this computer'}"
            elif kind == _BOOT:
                what, message = "boot", f"System started ({host})"
            elif kind == _END:
                what, message = "logout", f"Session on {terminal} ended"
            else:
                continue  # run levels and waiting terminals
            yield NormalizedEvent(
                timestamp=epoch_timestamp(seconds),
                platform="linux",
                source=self.name,
                event_type=what,
                source_ip=ip,
                username=user or None,
                message=f"{message} on {terminal}" if what.startswith("login") and terminal else message,
                raw_event={"type": kind, "pid": process, "terminal": terminal, "user": user, "host": host},
                source_file=str(file_path),
                parser_name=self.name,
                parser_version=self.version,
                source_specific={"terminal": terminal, "pid": process},
            )


def _address(host: str, address: bytes) -> Optional[str]:
    try:
        return str(ipaddress.ip_address(host))
    except ValueError:
        pass
    if not any(address):
        return None
    return str(ipaddress.ip_address(address if any(address[4:]) else address[:4]))
