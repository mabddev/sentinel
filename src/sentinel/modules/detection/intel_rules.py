"""Reports addresses in the evidence that are on threat lists or part of Tor."""

from __future__ import annotations

import ipaddress
from typing import Iterable

from sentinel.models.finding import Finding
from sentinel.modules.detection.common import Rule, make_finding
from sentinel.modules.intelligence.known import KnownAddresses

KNOWN_BAD = Rule(
    "SEN-I001", "Address on a threat list", "threat_intel", "T1071", "Application Layer Protocol", "both",
    "The address is on a public or imported list of attackers. Lists contain mistakes and shared addresses, so check what it did.",
)
TOR_CONTACT = Rule(
    "SEN-I002", "Contact with the Tor network", "tor", "T1090.003", "Multi-hop Proxy", "both",
    "Tor hides where someone connects from. It has honest uses, but check whether it is expected here.",
)
INTEL_RULES = (KNOWN_BAD, TOR_CONTACT)
_ORDER = ("info", "low", "medium", "high", "critical")


def detect_known_addresses(known: KnownAddresses, contacts: Iterable[tuple], scope: str) -> list[Finding]:
    """Report known addresses among ``(address, incoming, count, first time, reference)``.

    Addresses from one list are reported together, so a busy server does
    not produce hundreds of findings.
    """
    if not known.has_lists:
        return []
    groups: dict[tuple, dict] = {}
    for address, incoming, count, when, reference in contacts:
        try:
            parsed = ipaddress.ip_address(address)
        except ValueError:
            continue
        if not parsed.is_global:
            continue
        hits = [(KNOWN_BAD, name, severity) for name, _meaning, severity in known.lists(str(parsed))]
        if tor := known.tor(str(parsed)):
            if tor[0] or not incoming:  # only exit relays connect to other computers
                hits.append((TOR_CONTACT, "Tor", "medium"))
        for rule, name, severity in hits:
            group = groups.setdefault((rule, name, incoming), {"severity": severity, "addresses": {}, "when": when, "reference": reference})
            group["addresses"][str(parsed)] = group["addresses"].get(str(parsed), 0) + count
            if when and (not group["when"] or when < group["when"]):
                group.update(when=when, reference=reference)
    findings = []
    for (rule, name, incoming), group in groups.items():
        addresses = dict(sorted(group["addresses"].items(), key=lambda item: -item[1]))
        first = next(iter(addresses))
        who = first if len(addresses) == 1 else f"{len(addresses)} addresses"
        if rule is TOR_CONTACT:
            title = f"Activity through the Tor network: {who}" if incoming else f"A computer connected to Tor: {who}"
        else:
            title = f"Activity from an address on {name}: {who}" if incoming else f"Connection to an address on {name}: {who}"
        severity = group["severity"]
        if incoming and severity == "critical":
            severity = "high"
        findings.append(make_finding(
            rule, scope, [name, incoming], severity=severity, confidence="medium", title=title,
            explanation=f"{sum(addresses.values())} record(s) involve {who} listed by {name if rule is KNOWN_BAD else 'the Tor Project'}.",
            observed={
                "source_ip" if incoming else "destination_ip": first if len(addresses) == 1 else None,
                "list": name, "address_count": len(addresses), "addresses": dict(list(addresses.items())[:50]),
            },
            timestamp=group["when"], record_reference=group["reference"],
        ))
    return sorted(findings, key=lambda f: -_ORDER.index(f.severity))
