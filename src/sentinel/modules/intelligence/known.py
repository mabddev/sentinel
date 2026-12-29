"""Checks addresses against the stored Tor relays and threat lists."""

from __future__ import annotations

import bisect
import ipaddress
from pathlib import Path
from typing import Optional

from sentinel.core.database import get_connection
from sentinel.modules.intelligence.feeds import FEED_BY_NAME


class KnownAddresses:
    """Read-only view of the stored lists."""

    def __init__(self, db_path: Path):
        self._db_path = Path(db_path)
        self._starts: list[int] = []
        self._networks: list[tuple[int, str]] = []  # (last address, list name)
        self.has_lists = False
        if self._db_path.exists():
            with get_connection(self._db_path) as conn:
                self.has_lists = conn.execute(
                    "SELECT EXISTS (SELECT 1 FROM ioc_datasets) OR EXISTS (SELECT 1 FROM tor_snapshots)"
                ).fetchone()[0] == 1
                rows = conn.execute("SELECT value, source FROM ioc_indicators WHERE indicator_type = 'network'").fetchall()
            ranges = []
            for row in rows:
                try:
                    network = ipaddress.ip_network(row["value"], strict=False)
                except ValueError:
                    continue
                if network.version == 4:
                    ranges.append((int(network[0]), int(network[-1]), row["source"]))
            ranges.sort()
            self._starts = [r[0] for r in ranges]
            self._networks = [(r[1], r[2]) for r in ranges]

    def tor(self, address: str) -> Optional[tuple[bool, str]]:
        """Return ``(is exit, nickname)`` if the address is a Tor relay."""
        if not self.has_lists:
            return None
        with get_connection(self._db_path) as conn:
            row = conn.execute(
                "SELECT MAX(is_exit) AS is_exit, MAX(nickname) AS name FROM tor_relays WHERE ip_address = ?", (address,)
            ).fetchone()
        return None if row["is_exit"] is None else (bool(row["is_exit"]), row["name"] or "")

    def lists(self, value: str, kind: str = "ip") -> list[tuple[str, str, str]]:
        """Return ``(list, what it means, severity)`` for each list with the value."""
        if not self.has_lists:
            return []
        with get_connection(self._db_path) as conn:
            names = [
                r["source"] for r in conn.execute(
                    "SELECT DISTINCT source FROM ioc_indicators WHERE indicator_type = ? AND value = ?", (kind, value.lower())
                )
            ]
        if kind == "ip" and self._starts and ":" not in value:
            number = int(ipaddress.IPv4Address(value))
            index = bisect.bisect_right(self._starts, number) - 1
            if index >= 0 and number <= self._networks[index][0]:
                names.append(self._networks[index][1])
        result = []
        for name in dict.fromkeys(names):
            feed = FEED_BY_NAME.get(name)
            result.append((name or "Imported list", feed.meaning if feed else "On a list you imported", feed.severity if feed else "high"))
        return result
