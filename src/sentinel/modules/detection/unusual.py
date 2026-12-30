"""Learns what is normal in a log, and reports logins that do not fit.

Nothing is reported until enough is known: a user needs a number of logins on
several days.  The rule therefore finds nothing in short logs.
"""

from __future__ import annotations

import ipaddress
import re
from collections import Counter
from dataclasses import dataclass, field
from typing import Iterator, Optional

MIN_LOGINS = 20
MIN_DAYS = 5
DAY = 86400


@dataclass
class _Habits:
    """What is known about one user."""

    logins: int = 0
    days: set[int] = field(default_factory=set)
    networks: Counter = field(default_factory=Counter)
    hours: Counter = field(default_factory=Counter)

    @property
    def known(self) -> bool:
        return self.logins >= MIN_LOGINS and len(self.days) >= MIN_DAYS


def _network(address: str) -> Optional[str]:
    """Return the network of an outside address; people often get a new address in the same one."""
    try:
        ip = ipaddress.ip_address(address.removeprefix("::ffff:"))
    except ValueError:
        return None
    if ip.is_loopback or ip.is_unspecified or ip.is_link_local:
        return None
    return str(ipaddress.ip_network(f"{ip}/{16 if ip.version == 4 else 32}", strict=False))


_USER_FOLDER_RE = re.compile(r"\\(?:temp|downloads|appdata|public|programdata|perflogs|recycler|\$recycle\.bin)\\|^/(?:tmp|var/tmp|dev/shm)/", re.I)
_CHANGING_RE = re.compile(r"[0-9a-f]{8}-[0-9a-f-]{27}|\d+", re.I)  # versions, process numbers, and random folder names
MIN_PROGRAMS = 200


class ProgramHabits:
    """Notices a program that a computer never ran before, in a folder any user can write to."""

    def __init__(self) -> None:
        self._hosts: dict[str, tuple[set[str], set[int], list[int]]] = {}

    def add(self, host: str, path: str, time: Optional[float]) -> Optional[str]:
        """Learn from a started program.  Returns an explanation if it is new."""
        if not path or time is None:
            return None
        known, days, starts = self._hosts.setdefault(host.lower(), (set(), set(), [0]))
        name = _CHANGING_RE.sub("#", path.lower())
        new = name not in known
        enough = starts[0] >= MIN_PROGRAMS and len(days) >= MIN_DAYS
        known.add(name)
        days.add(int(time // DAY))
        starts[0] += 1
        if new and enough and _USER_FOLDER_RE.search(path):
            return f"None of {starts[0] - 1:,} earlier program starts on {len(days)} days was this program, and any user can write to its folder."
        return None


class LoginHabits:
    """Compares each login with the user's earlier ones."""

    def __init__(self) -> None:
        self._users: dict[str, _Habits] = {}

    def add(self, user: str, address: str, time: Optional[float]) -> Iterator[tuple[str, str]]:
        """Learn from a successful login.  Yields ``(what, explanation)`` for each thing that is new."""
        network = _network(address)
        name = user.lower()
        if not name or name.endswith("$") or time is None or network is None:  # computers log in on their own
            return
        habits = self._users.setdefault(name, _Habits())
        hour = int(time % DAY // 3600)
        if habits.known:
            if not habits.networks[network]:
                yield (
                    f"First login of {user} from {address}",
                    f"{habits.logins} earlier logins came from {len(habits.networks)} other network(s).",
                )
            near = sum(habits.hours[(hour + step) % 24] for step in (-2, -1, 0, 1, 2))
            if not near:
                yield (
                    f"{user} logged in at an unusual hour",
                    f"None of {habits.logins} earlier logins on {len(habits.days)} days was near {hour:02d}:00 UTC.",
                )
        habits.logins += 1
        habits.days.add(int(time // DAY))
        habits.networks[network] += 1
        habits.hours[hour] += 1
