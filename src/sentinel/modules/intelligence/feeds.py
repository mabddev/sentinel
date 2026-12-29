"""Threat lists that SENTINEL downloads by itself.

All of them are free and need no account.  Only the list is requested; nothing
about the user's evidence is sent.
"""

from __future__ import annotations

import csv
import ipaddress
import json
import re
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Callable, Iterable, Optional

from sentinel.core.database import get_connection
from sentinel.core.logging import get_logger
from sentinel.modules.intelligence.web import WebError, fetch

log = get_logger(__name__)

MAX_AGE_HOURS = 12.0
_ADDRESS_RE = re.compile(r"^[0-9a-fA-F.:]+(?:/\d{1,3})?$")

Entry = tuple  # (indicator type, value)


def _lines(data: bytes) -> list[str]:
    return [line.strip() for line in data.decode("utf-8", "replace").splitlines()]


def _entries(values: Iterable[str]) -> list[Entry]:
    """Keep valid public addresses and networks."""
    found: dict[Entry, None] = {}
    for value in values:
        if not _ADDRESS_RE.match(value):
            continue
        try:
            network = ipaddress.ip_network(value, strict=False)
        except ValueError:
            continue
        if network.is_private or network.prefixlen < 8:  # a wrong entry must not flag half the internet
            continue
        single = network.num_addresses == 1
        found[("ip", str(network.network_address)) if single else ("network", str(network))] = None
    return list(found)


def _plain_list(data: bytes) -> list[Entry]:
    return _entries(line.split("#")[0].strip() for line in _lines(data))


def _spamhaus(data: bytes) -> list[Entry]:
    values = []
    for line in _lines(data):
        try:
            values.append(json.loads(line).get("cidr", ""))
        except (ValueError, AttributeError):
            continue
    return _entries(values)


def _feodo(data: bytes) -> list[Entry]:
    rows = csv.DictReader(line for line in _lines(data) if line and not line.startswith("#"))
    return _entries((row.get("dst_ip") or "") for row in rows)


@dataclass(frozen=True)
class Feed:
    """One list that can be downloaded."""

    name: str
    url: str
    meaning: str
    severity: str
    parse: Callable[[bytes], list[Entry]]


TOR_NAME = "Tor Project"
TOR_URL = (
    "https://onionoo.torproject.org/details?type=relay&running=true"
    "&fields=nickname,or_addresses,exit_addresses,flags"
)
TOR_EXITS_URL = "https://check.torproject.org/torbulkexitlist"

FEEDS = (
    Feed("Spamhaus DROP", "https://www.spamhaus.org/drop/drop_v4.json", "Networks run by criminals", "high", _spamhaus),
    Feed("Feodo Tracker", "https://feodotracker.abuse.ch/downloads/ipblocklist.csv", "Servers that control botnets", "critical", _feodo),
    Feed("Emerging Threats", "https://rules.emergingthreats.net/blockrules/compromised-ips.txt", "Compromised computers", "medium", _plain_list),
    Feed("CINS Army", "https://cinsscore.com/list/ci-badguys.txt", "Addresses seen attacking others", "medium", _plain_list),
    Feed("blocklist.de", "https://lists.blocklist.de/lists/all.txt", "Addresses reported for attacks", "medium", _plain_list),
)
FEED_BY_NAME = {feed.name: feed for feed in FEEDS}


@dataclass
class FeedStatus:
    """What is stored for one list."""

    name: str
    meaning: str
    entries: int = 0
    updated: Optional[str] = None
    error: str = ""

    @property
    def is_old(self) -> bool:
        if not self.updated:
            return True
        return datetime.now(timezone.utc) - datetime.fromisoformat(self.updated) > timedelta(hours=MAX_AGE_HOURS)


class FeedService:
    """Downloads the lists and stores them for matching."""

    def __init__(self, db_path: Path):
        self.db_path = Path(db_path)

    def status(self) -> list[FeedStatus]:
        """Describe the stored copy of every list."""
        stored: dict[str, tuple[int, str]] = {}
        if self.db_path.exists():
            with get_connection(self.db_path) as conn:
                for row in conn.execute("SELECT name, indicator_count, import_time FROM ioc_datasets WHERE status = 'online'"):
                    stored[row["name"]] = (row["indicator_count"], row["import_time"])
                for row in conn.execute("SELECT record_count, import_time FROM tor_snapshots WHERE status = 'online'"):
                    stored[TOR_NAME] = (row["record_count"], row["import_time"])
        result = [FeedStatus(TOR_NAME, "Relays that hide where someone connects from")]
        result += [FeedStatus(feed.name, feed.meaning) for feed in FEEDS]
        for item in result:
            if item.name in stored:
                item.entries, item.updated = stored[item.name]
        return result

    def update(self, *, only_old: bool = False, cancel=None) -> list[FeedStatus]:
        """Download the lists.  One that fails keeps its previous copy."""
        wanted = [s.name for s in self.status() if s.is_old or not only_old]
        errors: dict[str, str] = {}
        if wanted:
            with ThreadPoolExecutor(max_workers=6) as pool:
                jobs = {name: pool.submit(_download_tor if name == TOR_NAME else FeedService._download, name) for name in wanted}
                for name, job in jobs.items():
                    try:
                        entries = job.result()
                        if cancel and cancel():
                            break
                        if entries:
                            self._store_tor(entries) if name == TOR_NAME else self._store(name, entries)
                        elif name != "Feodo Tracker":  # that list is empty when no botnet is active
                            raise WebError("the list was empty")
                    except WebError as exc:
                        errors[name] = str(exc)
                        log.warning("Could not update %s: %s", name, exc)
        result = self.status()
        for item in result:
            item.error = errors.get(item.name, "")
        return result

    @staticmethod
    def _download(name: str) -> list[Entry]:
        feed = FEED_BY_NAME[name]
        return feed.parse(fetch(feed.url))

    def _store(self, name: str, entries: list[Entry]) -> None:
        now = datetime.now(timezone.utc).isoformat()
        with get_connection(self.db_path) as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
                old = [r["id"] for r in conn.execute("SELECT id FROM ioc_datasets WHERE name = ? AND status = 'online'", (name,))]
                for dataset in old:
                    conn.execute(
                        "DELETE FROM ioc_matches WHERE indicator_id IN (SELECT id FROM ioc_indicators WHERE dataset_id = ?)", (dataset,)
                    )
                    conn.execute("DELETE FROM ioc_indicators WHERE dataset_id = ?", (dataset,))
                    conn.execute("DELETE FROM ioc_datasets WHERE id = ?", (dataset,))
                dataset = conn.execute(
                    "INSERT INTO ioc_datasets (name, source, import_time, indicator_count, status) VALUES (?, ?, ?, ?, 'online')",
                    (name, FEED_BY_NAME[name].url, now, len(entries)),
                ).lastrowid
                conn.executemany(
                    "INSERT INTO ioc_indicators (dataset_id, indicator_type, value, confidence, source) VALUES (?, ?, ?, 'medium', ?)",
                    ((dataset, kind, value, name) for kind, value in entries),
                )
                conn.execute("COMMIT")
            except BaseException:
                conn.execute("ROLLBACK")
                raise

    def _store_tor(self, relays: list[tuple[str, bool, str]]) -> None:
        now = datetime.now(timezone.utc).isoformat()
        with get_connection(self.db_path) as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
                old = [r["id"] for r in conn.execute("SELECT id FROM tor_snapshots WHERE status = 'online'")]
                for snapshot in old:
                    for table, column in (("tor_matches", "snapshot_id"), ("tor_relays", "snapshot_id"), ("tor_snapshots", "id")):
                        conn.execute(f"DELETE FROM {table} WHERE {column} = ?", (snapshot,))
                snapshot = conn.execute(
                    "INSERT INTO tor_snapshots (snapshot_date, source, import_time, record_count, status) VALUES (?, ?, ?, ?, 'online')",
                    (now[:10], TOR_NAME, now, len(relays)),
                ).lastrowid
                conn.executemany(
                    "INSERT INTO tor_relays (snapshot_id, ip_address, is_exit, nickname) VALUES (?, ?, ?, ?)",
                    ((snapshot, ip, int(is_exit), nickname) for ip, is_exit, nickname in relays),
                )
                conn.execute("COMMIT")
            except BaseException:
                conn.execute("ROLLBACK")
                raise


def _download_tor(_name: str) -> list[tuple[str, bool, str]]:
    """Return ``(address, is exit, nickname)`` for every running relay."""
    try:
        relays = parse_tor_details(fetch(TOR_URL, timeout=60.0))
        if relays:
            return relays
    except WebError as exc:
        log.info("Tor relay details are unavailable (%s); using the exit list", exc)
    return [(value, True, "") for kind, value in _plain_list(fetch(TOR_EXITS_URL)) if kind == "ip"]


def parse_tor_details(data: bytes) -> list[tuple[str, bool, str]]:
    """Read the Tor Project's relay details."""
    try:
        relays = json.loads(data)["relays"]
    except (ValueError, KeyError, TypeError):
        raise WebError("the relay list could not be read") from None
    found: dict[str, tuple[bool, str]] = {}
    for relay in relays:
        name = str(relay.get("nickname") or "")[:64]
        leaving = relay.get("exit_addresses") or []
        is_exit = "Exit" in (relay.get("flags") or [])
        own = [a.rsplit(":", 1)[0].strip("[]") for a in relay.get("or_addresses") or []]
        for address, exits in [*((a, is_exit) for a in own), *((a, True) for a in leaving)]:
            try:
                address = str(ipaddress.ip_address(address))
            except ValueError:
                continue
            found[address] = (exits or found.get(address, (False, ""))[0], name)
    return [(address, exits, name) for address, (exits, name) in found.items()]
