"""Logs that name their columns in a ``#Fields`` line: IIS and other W3C logs, the Windows firewall, and Zeek."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Optional

from sentinel.core.parser_registry import LineParser
from sentinel.models.event import NormalizedEvent
from sentinel.modules.logs.parsers import epoch_timestamp, open_log, parse_timestamp

_HEADER_RE = re.compile(r"^#fields:?[ \t]", re.IGNORECASE)
_SOURCE = ("c-ip", "src-ip", "id.orig_h", "src")
_TARGET = ("s-ip", "dst-ip", "id.resp_h", "dst")
_USER = ("cs-username", "user", "username")


class FieldsParser(LineParser):
    name = "fields"
    version = "1.0"

    def __init__(self):
        self._columns: dict[str, list[str]] = {}  # file -> columns, for files that are being watched

    def detect(self, file_path: Path, peek: bytes) -> float:
        lines = peek.decode("utf-8", "replace").splitlines()
        return 0.95 if any(_HEADER_RE.match(line) for line in lines[:20]) else 0.0

    def parse_line(self, line: str, file_path: Path, line_number: int) -> Optional[NormalizedEvent]:
        line = line.rstrip("\r\n")
        key = str(file_path)
        if _HEADER_RE.match(line):
            self._columns[key] = line.split("\t")[1:] if "\t" in line else line.split()[1:]
            return None
        if key not in self._columns:
            self._columns[key] = self._read_columns(file_path)
        columns = self._columns[key]
        if line.startswith("#") or not columns:
            return None
        values = line.split("\t") if "\t" in line else line.split()
        fields = {c: v for c, v in zip(columns, values) if v not in ("-", "(empty)", "")}

        def first(names: tuple[str, ...]) -> Optional[str]:
            return next((fields[n] for n in names if n in fields), None)

        when = epoch_timestamp(fields["ts"]) if "ts" in fields else parse_timestamp(f"{fields.get('date', '')} {fields.get('time', '')}")
        source, user = first(_SOURCE), first(_USER)
        message = "  ".join(f"{k}={v}" for k, v in fields.items() if k not in ("date", "time", "ts", "uid"))
        if "cs-method" in fields:  # the form of other web servers, which the rules know
            query = f"?{fields['cs-uri-query']}" if "cs-uri-query" in fields else ""
            agent = fields.get("cs(User-Agent)", "-").replace("+", " ")
            message = (
                f'{source or "-"} - {user or "-"} [{fields.get("date", "")} {fields.get("time", "")}] '
                f'"{fields["cs-method"]} {fields.get("cs-uri-stem", "")}{query}" {fields.get("sc-status", "000")} - "-" "{agent}"'
            )
        return NormalizedEvent(
            timestamp=when,
            source=fields.get("s-sitename") or file_path.name.split(".")[0],
            event_type=fields.get("action") or fields.get("note"),
            source_ip=source,
            destination_ip=first(_TARGET),
            username=user,
            hostname=fields.get("s-computername"),
            message=message,
            raw_event={"line": line},
            source_file=key,
            parser_name=self.name,
            parser_version=self.version,
            line_number=line_number,
            source_specific=fields,
        )

    @staticmethod
    def _read_columns(file_path: Path) -> list[str]:
        columns: list[str] = []
        with open_log(file_path) as f:
            for line in f:
                if _HEADER_RE.match(line):
                    line = line.rstrip("\r\n")
                    columns = line.split("\t")[1:] if "\t" in line else line.split()[1:]
        return columns
