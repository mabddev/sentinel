"""Answers "who is this?" for an address, domain, or file hash.

Combines the downloaded lists with free services that need no account.
"""

from __future__ import annotations

import ipaddress
import re
import socket
import urllib.parse
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Optional

from sentinel.modules.intelligence.known import KnownAddresses
from sentinel.modules.intelligence.web import WebError, fetch_json

SERVICES = "ipwho.is, SANS Internet Storm Center, Shodan InternetDB, rdap.org, and CIRCL hashlookup"
_DOMAIN_RE = re.compile(r"^(?=.{4,253}$)(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{1,62}$")


@dataclass
class LookupReport:
    """Everything found out about one value."""

    value: str
    kind: str = ""
    verdict: str = "Nothing bad known"
    severity: str = "info"
    facts: list[tuple[str, str]] = field(default_factory=list)  # (what, answer)
    problems: list[str] = field(default_factory=list)

    def worsen(self, severity: str, verdict: str) -> None:
        order = ("info", "low", "medium", "high", "critical")
        if order.index(severity) > order.index(self.severity):
            self.severity, self.verdict = severity, verdict


def look_up(value: str, db_path: Path, cancel=None) -> LookupReport:
    """Collect what is known about ``value``."""
    text = value.strip().strip("[]<>\"'").replace("[.]", ".").replace("hxxp", "http")  # undo common "defanging"
    if "://" in text:
        text = urllib.parse.urlsplit(text).hostname or ""
    text = text.rstrip("./").lower()
    report = LookupReport(text or value)
    try:
        address = ipaddress.ip_address(text)
    except ValueError:
        address = None
    if address is not None:
        report.kind = "address"
        _check_address(report, address, db_path)
    elif re.fullmatch(r"[0-9a-f]{32}|[0-9a-f]{40}|[0-9a-f]{64}", text):
        report.kind = "file hash"
        _check_hash(report)
    elif _DOMAIN_RE.match(text):
        report.kind = "domain"
        _check_domain(report, db_path)
    else:
        report.verdict = "Not an IP address, domain, link, or file hash"
    return report


def _run(report: LookupReport, sources: dict[str, Callable[[], list[tuple[str, str]]]]) -> None:
    """Ask several services at once.  One that fails does not stop the others."""
    with ThreadPoolExecutor(max_workers=len(sources)) as pool:
        jobs = {name: pool.submit(source) for name, source in sources.items()}
        for name, job in jobs.items():
            try:
                report.facts += job.result()
            except WebError as exc:
                report.problems.append(f"{name}: {exc}")
            except (AttributeError, KeyError, TypeError, ValueError):
                report.problems.append(f"{name}: the answer could not be read")


def _check_lists(report: LookupReport, address: str, db_path: Path) -> None:
    known = KnownAddresses(db_path)
    if not known.has_lists:
        report.problems.append("The threat lists are not downloaded yet; press Update lists")
    if tor := known.tor(address):
        exits, nickname = tor
        report.facts.append(("Tor", f"{'Exit relay' if exits else 'Relay'} {nickname}".strip()))
        report.worsen("medium", "Tor exit relay" if exits else "Tor relay")
    for name, meaning, severity in known.lists(address):
        report.facts.append((name, meaning))
        report.worsen(severity, f"On a threat list: {name}")


def _check_address(report: LookupReport, address, db_path: Path) -> None:
    if not address.is_global:
        report.verdict = "Private address: only your own network knows it"
        return
    ip = str(address)
    _check_lists(report, ip, db_path)

    def place() -> list[tuple[str, str]]:
        data = fetch_json(f"https://ipwho.is/{ip}")
        if not data.get("success"):
            raise WebError(str(data.get("message") or "no answer"))
        network = data.get("connection") or {}
        where = ", ".join(str(data[k]) for k in ("city", "country") if data.get(k))
        owner = network.get("org") or network.get("isp") or ""
        return [("Location", where or "unknown"), ("Owner", f"{owner} (AS{network.get('asn')})" if owner else "unknown")]

    def attacks() -> list[tuple[str, str]]:
        data = fetch_json(f"https://isc.sans.edu/api/ip/{ip}?json")["ip"]
        facts = []
        if targets := int(data.get("attacks") or 0):
            facts.append(("Reported attacks (SANS)", f"{targets:,} targets, last on {data.get('maxdate') or 'unknown date'}"))
            if targets >= 5:
                report.worsen("medium", "Reported for attacks")
        if contact := data.get("asabusecontact"):
            facts.append(("Report abuse to", str(contact)))
        return facts

    def exposure() -> list[tuple[str, str]]:
        try:
            data = fetch_json(f"https://internetdb.shodan.io/{ip}")
        except WebError as exc:
            if "nothing is known" in str(exc):
                return [("Open ports (Shodan)", "none seen")]
            raise
        facts = [("Open ports (Shodan)", ", ".join(map(str, data.get("ports") or [])) or "none seen")]
        for key, label in (("hostnames", "Names"), ("tags", "Tags"), ("vulns", "Known weaknesses")):
            if data.get(key):
                facts.append((label, ", ".join(map(str, data[key][:15]))))
        return facts

    _run(report, {"ipwho.is": place, "SANS": attacks, "Shodan InternetDB": exposure})


def _check_domain(report: LookupReport, db_path: Path) -> None:
    name = report.value
    for list_name, meaning, severity in KnownAddresses(db_path).lists(name, kind="domain"):
        report.facts.append((list_name, meaning))
        report.worsen(severity, f"On a threat list: {list_name}")

    def addresses() -> list[tuple[str, str]]:
        try:
            found = sorted({str(info[4][0]) for info in socket.getaddrinfo(name, None)})
        except (OSError, UnicodeError):
            return [("Addresses", "none; the name does not exist or is switched off")]
        for ip in found[:10]:
            _check_lists(report, ip, db_path)
        return [("Addresses", ", ".join(found[:10]))]

    def registration() -> list[tuple[str, str]]:
        # The registry only knows the registered name, not names below it.
        parts = name.split(".")
        for start in range(max(0, len(parts) - 3), len(parts) - 1):
            try:
                data = fetch_json(f"https://rdap.org/domain/{urllib.parse.quote('.'.join(parts[start:]))}")
            except WebError as exc:
                if "nothing is known" in str(exc):
                    continue
                raise
            dates = {e.get("eventAction"): str(e.get("eventDate") or "")[:10] for e in data.get("events") or []}
            return [(label, dates[key]) for key, label in (("registration", "Registered"), ("expiration", "Expires")) if dates.get(key)]
        return [("Registered", "no public record")]

    _run(report, {"DNS": addresses, "rdap.org": registration})


def _check_hash(report: LookupReport) -> None:
    kind = {32: "md5", 40: "sha1", 64: "sha256"}[len(report.value)]

    def known_file() -> list[tuple[str, str]]:
        try:
            data = fetch_json(f"https://hashlookup.circl.lu/lookup/{kind}/{report.value}")
        except WebError as exc:
            if "nothing is known" in str(exc):
                return [("Known software (CIRCL)", "not in the list; this alone is not a bad sign")]
            raise
        if data.get("KnownMalicious"):
            report.worsen("critical", "Known malware")
            return [("Known malware (CIRCL)", str(data["KnownMalicious"]))]
        report.verdict = "File from known software"
        product = data.get("ProductCode") or {}
        name = product.get("ProductName") if isinstance(product, dict) else ""
        return [("Known software (CIRCL)", " ".join(str(x) for x in (data.get("FileName"), name) if x) or "yes")]

    _run(report, {"CIRCL hashlookup": known_file})


def summary_text(report: LookupReport, extra: Optional[list[str]] = None) -> str:
    """Return the report as plain text."""
    lines = [f"{report.value}: {report.verdict}", ""]
    lines += [f"{what}: {answer}" for what, answer in report.facts]
    lines += [f"No answer from {p}" if ":" in p else p for p in report.problems]
    return "\n".join([*lines, *(extra or [])]).strip()
