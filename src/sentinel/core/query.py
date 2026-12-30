"""The small search language of the filter boxes.

    failed password            both words
    "failed password"          the exact words
    -sshd                      without this word
    4625|4771                  one of these; also "remote desktop"|rdp
    ip:10.0.0.5 user:root      only in this field
    after:2026-01-15           from this time (UTC), also after:"2026-01-15 09:30"
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any, Iterable, Mapping, Optional

_TERM_RE = re.compile(r'(?P<no>-)?(?:(?P<field>[A-Za-z]+):)?(?P<value>(?:"[^"]*(?:"|$)|[^\s"|]\S*?(?=[|\s]|$))(?:\|(?:"[^"]*(?:"|$)|[^\s"|]\S*?(?=[|\s]|$)))*|\S+)')
_PART_RE = re.compile(r'"([^"]*)"?|([^|]+)')
_TIME_RE = re.compile(r"\d{4}(?:-\d{2}(?:-\d{2}(?:[T ]\d{2}(?::\d{2}(?::\d{2})?)?)?)?)?")
# What users type -> column of the events table
EVENT_FIELDS = {
    "ip": ("source_ip", "destination_ip"), "user": ("username",), "host": ("hostname",), "source": ("source",), "id": ("event_id",),
    "type": ("event_type",), "severity": ("severity",), "message": ("message",),
}
FINDING_FIELDS = ("severity", "ip", "user", "host", "file", "technique", "rule", "status", "note")
_TIMES = ("after", "before")


@dataclass(frozen=True)
class Term:
    text: str  # in lower case
    field: str = ""
    without: bool = False
    others: tuple[str, ...] = ()  # each of them fits as well as the text

    @property
    def choices(self) -> tuple[str, ...]:
        return (self.text, *self.others)


def parse(text: str, fields: Iterable[str]) -> list[Term]:
    """Split a search into terms.  An unknown name before a colon is part of the text, as in ``http://x``."""
    known, terms = {*fields, *_TIMES}, []
    for match in _TERM_RE.finditer(text):
        name = (match["field"] or "").lower()
        parts = [exact or word for exact, word in _PART_RE.findall(match["value"]) if exact or word]
        if name and name not in known:
            if match["value"].startswith('"'):
                parts[:1] = [f"{match['field']}:{parts[0]}"] if parts else [f"{match['field']}:"]
            else:
                parts = [part for exact, word in _PART_RE.findall(f"{match['field']}:{match['value']}") if (part := exact or word)]
            name = ""
        if not parts:
            continue
        value = parts[0]
        if name in _TIMES:
            if not _TIME_RE.fullmatch(value):
                continue  # still being typed
            value = value.replace(" ", "T")
        others = () if name in _TIMES else tuple(p.lower() for p in parts[1:])
        terms.append(Term(value.lower() if name not in _TIMES else value, name, bool(match["no"]), others))
    return terms


def around(time: Optional[str], minutes: int) -> list[str]:
    """Return the words that keep only what happened close to ``time``."""
    try:
        moment = datetime.fromisoformat(str(time)[:19].replace(" ", "T"))
    except ValueError:
        return []
    span = timedelta(minutes=minutes)
    return [f"after:{(moment - span).isoformat()}", f"before:{(moment + span).isoformat()}"]


def _in_time(term: Term, time: str) -> bool:
    # ISO times sort as text; "before" a day means before that day begins
    return bool(time) and (time >= term.text if term.field == "after" else time < term.text)


def matches(terms: Iterable[Term], text: str, fields: Mapping[str, Any], time: Optional[str]) -> bool:
    """Test one record.  ``text`` is everything that can be searched, in lower case."""
    for term in terms:
        if term.field in _TIMES:
            found = _in_time(term, (time or "").replace(" ", "T"))
        elif term.field:
            value = str(fields.get(term.field) or "").lower()
            found = any(choice in value for choice in term.choices)
        else:
            found = any(choice in text for choice in term.choices)
        if found == term.without:
            return False
    return True


def event_condition(text: str) -> tuple[str, list[str]]:
    """Return an SQL condition on the events table, and its values."""
    everything = " || ' ' || ".join(
        f"coalesce({c}, '')" for c in ("substr(timestamp, 1, 19)", "platform", "source", "event_type", "event_id", "severity", "source_ip", "destination_ip",
                                       "username", "hostname", "message")
    )
    parts, values = ["1"], []
    for term in parse(text, EVENT_FIELDS):
        if term.field in _TIMES:
            part = f"coalesce(replace(timestamp, ' ', 'T') {'>=' if term.field == 'after' else '<'} ?, 0)"
        else:
            columns = EVENT_FIELDS.get(term.field)
            where = " || ' ' || ".join(f"coalesce({c}, '')" for c in columns) if columns else everything
            part = " OR ".join(f"instr(lower({where}), ?) > 0" for _choice in term.choices)
        parts.append(f"NOT ({part})" if term.without else f"({part})")
        values.extend(term.choices)
    return " AND ".join(parts), values
