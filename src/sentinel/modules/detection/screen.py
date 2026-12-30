"""Finds the events that a rule could match with the Rust module, so that Python looks only at those.

Most events in a log match nothing.  The Rust module gets a description of all
rules and checks many events at once.  It may pass on an event that turns out
to be harmless, but never drops one that a rule would match, so the findings
are the same without it.
"""

from __future__ import annotations

import json
import re
from types import SimpleNamespace
from typing import Any, Iterable, Iterator, Mapping, Optional, Union

from sentinel.modules.detection import patterns, sigma, windows_rules
from sentinel.modules.detection.sigma import SigmaRule, plan_of
from sentinel.modules.logs import fast
from sentinel.modules.logs.parsers.snapshot_parser import SOURCE as SNAPSHOT

BATCH = 4000
Hint = Union[bool, list[int]]  # which Sigma rules to try: all, or those with these numbers


def _pattern(compiled: re.Pattern) -> list[str]:
    return [compiled.pattern, "".join(letter for letter, flag in (("i", re.I), ("m", re.M), ("s", re.S)) if compiled.flags & flag)]


class EventScreen:
    """Knows a set of Sigma rules and the built-in rules."""

    def __init__(self, rules: list[SigmaRule], messages: Iterable[re.Pattern], request: re.Pattern, known: Iterable[tuple[str, str]]):
        self._rules = rules
        description = {
            "rules": [[r.plan, r.needs and [[name, sorted(values)] for name, values in r.needs.items()]] for r in rules],
            "checks": [
                *([number, log, []] for number, log in known),
                *([number, log, [[names, *_pattern(p)] for names, p in where]] for number, log, where in windows_rules.screens()),
            ],
            "types": ["alert", "authentication", "open_port"],
            "sources": [SNAPSHOT],
            "messages": [_pattern(p) for p in messages],
            "commands": [_pattern(c[4]) for c in patterns.COMMANDS],
            "words": [c[3].split() for c in patterns.COMMANDS],
            "web": [*(_pattern(p) for _name, _severity, p in patterns.WEB_ATTACKS), _pattern(patterns.SCANNER_AGENTS)],
            "request": request.pattern,
            "windows": list(sigma.WINDOWS_LOGS),
            "aliases": [[number, alias, name] for number, names in sigma.ALIASES.items() for alias, name in names.items()],
        }
        self._screen = fast.rust.Screen(json.dumps(description))

    def _applies(self, windows: bool, channel: str, event_id: str, web: bool, audit: bool) -> list[int]:
        record: Any = SimpleNamespace(windows=windows, channel=channel, event_id=event_id, web=web, text="msg=audit(" if audit else "")
        return [n for n, rule in enumerate(self._rules) if rule.applies_to(record)]

    def check(self, rows: list[Mapping[str, Any]]) -> list[Optional[Hint]]:
        """Return for each event None if no rule can match, or which Sigma rules to try."""
        return self._screen.check([
            (r["message"] or "", r["source_specific"] or "{}", r["source"] or "", r["event_id"] or "", r.get("event_type"), r["source_ip"] or "", r.get("platform") or "")
            for r in rows
        ], self._applies)


def worth_checking(screen: Optional[EventScreen], rows: Iterable[Mapping[str, Any]], everything: bool, cancel=None) -> Iterator[tuple[dict, Hint]]:
    """Yield the events that a rule could match, or every one if ``everything`` is set."""
    batch: list[dict] = []

    def checked() -> Iterator[tuple[dict, Hint]]:
        hints = screen.check(batch) if screen else [True] * len(batch)
        for row, hint in zip(batch, hints):
            if hint is not None or everything:
                yield row, hint if hint is not None else []

    for row in rows:
        batch.append(dict(row))
        if len(batch) == BATCH:
            if cancel and cancel():
                return
            yield from checked()
            batch = []
    yield from checked()
