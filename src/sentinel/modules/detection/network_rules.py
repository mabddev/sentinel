"""Detection rules for parsed packet captures."""

from __future__ import annotations

import ipaddress
import re
import statistics
from collections import defaultdict
from functools import lru_cache

from sentinel.models.finding import Finding
from sentinel.modules.detection.common import densest_window, entropy, iso, make_finding, threshold
from sentinel.modules.detection.patterns import SCANNER_AGENTS, match_web_attack
from sentinel.modules.network.pcap_parser import PacketInfo, PcapParseResult

_SYN, _ACK = 0x02, 0x10
# Default listener ports of common attack tools and old backdoors.
_TOOL_PORTS = {1337: "common backdoor", 4444: "Metasploit default", 5555: "Android debug bridge / backdoor",
               6666: "common backdoor", 6667: "IRC botnet control", 12345: "NetBus", 31337: "Back Orifice"}
_IGNORED_SUFFIXES = (".arpa", ".local", ".lan", ".home", ".internal")
_TWO_PART_SUFFIX = re.compile(r"^(?:co|com|net|org|gov|edu|ac)\.[a-z]{2}$")
MIN_UPLOAD_BYTES = 20 * 1024 * 1024


@lru_cache(maxsize=8192)
def _is_internal(ip: str) -> bool:
    try:
        address = ipaddress.ip_address(ip)
    except ValueError:
        return False
    # is_global is False for documentation ranges, which samples and demos use as "the internet".
    return any(address in net for net in _INTERNAL_NETS if net.version == address.version)


_INTERNAL_NETS = tuple(
    ipaddress.ip_network(n)
    for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "169.254.0.0/16", "fc00::/7", "fe80::/10", "::1/128")
)


def registered_domain(name: str) -> str:
    """Approximate the registered domain, e.g. ``a.b.example.com`` -> ``example.com``."""
    labels = name.lower().rstrip(".").split(".")
    keep = 3 if len(labels) > 2 and _TWO_PART_SUFFIX.match(".".join(labels[-2:])) else 2
    return ".".join(labels[-keep:])


def _looks_random(label: str) -> bool:
    if len(label) < 12 or label.startswith("xn--"):
        return False
    letters = [c for c in label if c.isalpha()]
    vowels = sum(c in "aeiouy" for c in letters)
    odd_vowels = not letters or vowels / len(letters) < 0.25
    digits = sum(c.isdigit() for c in label) / len(label)
    return entropy(label) >= 3.2 and (odd_vowels or digits > 0.3)


def detect_in_capture(result: PcapParseResult, *, scope: str, sensitivity: str = "normal", cancel=None) -> list[Finding]:
    """Run every network rule over a parsed capture that kept all its packets."""
    detector = NetworkDetector(sensitivity)
    for index, packet in enumerate(result.packets):
        if cancel and index % 2000 == 0 and cancel():
            return []
        detector.add_packet(packet)
    return detector.finish(result, scope=scope)


class NetworkDetector:
    """Collects what the rules need packet by packet, without keeping packets."""

    def __init__(self, sensitivity: str = "normal"):
        self._sensitivity = sensitivity
        self._ports: dict[tuple, set] = defaultdict(set)
        self._hosts: dict[tuple, set] = defaultdict(set)
        self._first_seen: dict[tuple, float] = {}
        self._syn_times: dict[tuple, list] = defaultdict(list)
        self._target_syns: dict[tuple, list] = defaultdict(list)
        self._target_acks: dict[tuple, int] = defaultdict(int)
        self._target_sources: dict[tuple, set] = defaultdict(set)
        self._sent: dict[tuple, int] = defaultdict(int)
        self._logins: dict[tuple, list] = defaultdict(list)
        self._tool_ports: dict[tuple, PacketInfo] = {}
        self._big_icmp: dict[tuple, list] = defaultdict(list)  # (time, size)
        self._queries: dict[tuple, set] = defaultdict(set)
        self._random_names: dict[str, set] = defaultdict(set)
        self._web: dict[tuple, list] = defaultdict(list)
        self._scanners: dict[tuple, list] = defaultdict(list)

    def add_packet(self, p: PacketInfo) -> None:
        """Take one packet into account."""
        if not p.src_ip or not p.dst_ip:
            return
        pair = (p.src_ip, p.dst_ip)
        self._sent[pair] += p.payload_length
        if p.tcp_flags is not None:
            service = (p.dst_ip, p.dst_port)
            if p.tcp_flags & _SYN and not p.tcp_flags & _ACK:
                self._ports[pair].add(p.dst_port)
                self._hosts[(p.src_ip, p.dst_port)].add(p.dst_ip)
                self._first_seen.setdefault(pair, p.epoch)
                self._first_seen.setdefault((p.src_ip, p.dst_port), p.epoch)
                self._syn_times[(*pair, p.dst_port)].append(p.epoch)
                self._target_syns[service].append(p.epoch)
                self._target_sources[service].add(p.src_ip)
                if p.dst_port in _TOOL_PORTS:
                    self._tool_ports.setdefault((*pair, p.dst_port), p)
            elif p.tcp_flags & _ACK and not p.tcp_flags & _SYN:
                self._target_acks[service] += 1
        if p.cleartext_auth:
            self._logins[(*pair, p.dst_port, p.cleartext_auth)].append(p.epoch)
        if p.protocol in ("icmp", "icmpv6") and p.payload_length > 500:
            self._big_icmp[pair].append((p.epoch, p.payload_length))
        if p.dns_query and not p.dns_query.lower().endswith(_IGNORED_SUFFIXES):
            name = p.dns_query.lower().rstrip(".")
            base = registered_domain(name)
            self._queries[(p.src_ip, base)].add(name)
            if _looks_random(base.split(".")[0]):
                self._random_names[p.src_ip].add(base)
        if p.http_method:
            if attack := match_web_attack(f"{p.http_uri} {p.http_user_agent or ''}"):
                self._web[(*pair, *attack)].append(p)
            if tool := SCANNER_AGENTS.search(p.http_user_agent or ""):
                self._scanners[(*pair, tool.group(1).lower())].append(p)

    def finish(self, result: PcapParseResult, *, scope: str) -> list[Finding]:
        """Return the findings for all packets seen."""
        findings: list[Finding] = []

        def add(rule_id, key, severity, confidence, title, explanation, observed, when=None) -> None:
            findings.append(
                make_finding(rule_id, scope, key, severity=severity, confidence=confidence, title=title,
                             explanation=explanation, observed=observed, timestamp=iso(when))
            )

        scan_limit = threshold(20, self._sensitivity)
        for (src, dst), tried in self._ports.items():
            if len(tried) >= scan_limit:
                add("SEN-N001", [src, dst], "high", "high", f"Port scan: {src} -> {dst}",
                    f"{src} tried to open {len(tried)} different ports.",
                    {"source_ip": src, "destination_ip": dst, "port_count": len(tried), "ports": sorted(tried)[:100]},
                    self._first_seen.get((src, dst)))
        for (src, port), targets in self._hosts.items():
            if len(targets) >= scan_limit and port not in (80, 443):
                add("SEN-N002", [src, port], "high", "medium", f"Host sweep on port {port} from {src}",
                    f"{src} tried port {port} on {len(targets)} hosts.",
                    {"source_ip": src, "port": port, "host_count": len(targets), "hosts": sorted(targets)[:100]},
                    self._first_seen.get((src, port)))
        flood_limit = threshold(200, self._sensitivity)
        for (dst, port), times in self._target_syns.items():
            peak = densest_window(times, 1.0)
            if peak >= flood_limit and self._target_acks[(dst, port)] < len(times):
                sources = self._target_sources[(dst, port)]
                add("SEN-N003", [dst, port], "critical", "medium", f"SYN flood against {dst}:{port}",
                    f"Up to {peak} connection requests per second from {len(sources)} address(es), mostly never completed.",
                    {"destination_ip": dst, "port": port, "peak_per_second": peak, "source_count": len(sources),
                     "source_ip": next(iter(sources)) if len(sources) == 1 else None}, min(times))
        for (src, dst, port), times in self._syn_times.items():
            beacon = _beacon(times, threshold(8, self._sensitivity))
            if beacon and not _is_internal(dst):
                interval, variation = beacon
                add("SEN-N004", [src, dst, port], "high", "medium", f"Beaconing: {src} -> {dst}:{port}",
                    f"{len(times)} connections about every {interval:.0f} seconds ({variation:.0%} variation).",
                    {"source_ip": src, "destination_ip": dst, "port": port, "connections": len(times),
                     "interval_seconds": round(interval, 1), "variation": round(variation, 3)}, min(times))
        for (src, base), names in self._queries.items():
            prefixes = [n[: -len(base) - 1] for n in names if len(n) > len(base)]
            long_names = [x for x in prefixes if len(x) >= 25 and entropy(x) >= 3.0]
            if len(long_names) >= threshold(15, self._sensitivity):
                add("SEN-N005", [src, base], "high", "medium", f"Possible DNS tunnelling to {base} from {src}",
                    f"{len(long_names)} long, unique names were looked up under {base}.",
                    {"source_ip": src, "domain": base, "unique_names": len(names), "samples": sorted(names)[:5]})
        for src, names in self._random_names.items():
            if len(names) >= threshold(8, self._sensitivity):
                add("SEN-N006", [src], "high", "medium", f"Random-looking domains requested by {src}",
                    f"{len(names)} different domains look machine-generated.",
                    {"source_ip": src, "domain_count": len(names), "samples": sorted(names)[:15]})
        for (src, dst, port, kind), times in self._logins.items():
            add("SEN-N007", [src, dst, port, kind], "high", "high", f"Unencrypted {kind}: {src} -> {dst}:{port}",
                "A login was sent without encryption. The credentials are not stored by SENTINEL.",
                {"source_ip": src, "destination_ip": dst, "port": port, "kind": kind, "packets": len(times)}, min(times))
        for ip, macs in result.arp_bindings.items():
            if len(macs) > 1:
                add("SEN-N008", [ip], "high", "medium", f"Possible ARP spoofing of {ip}",
                    f"{len(macs)} devices claimed this address.", {"source_ip": ip, "mac_addresses": sorted(macs)})
        upload_limit = MIN_UPLOAD_BYTES * threshold(10, self._sensitivity) // 10
        for (src, dst), size in self._sent.items():
            back = self._sent.get((dst, src), 0)
            if size >= upload_limit and size > back * 10 and _is_internal(src) and not _is_internal(dst):
                add("SEN-N009", [src, dst], "high", "low", f"Large upload: {src} -> {dst}",
                    f"{size / 1_048_576:.1f} MB sent and {back / 1_048_576:.1f} MB received.",
                    {"source_ip": src, "destination_ip": dst, "bytes_sent": size, "bytes_received": back})
        for (src, dst, port), p in self._tool_ports.items():
            # A port scan touches these ports too and is already reported.
            if len(self._ports[(src, dst)]) < scan_limit:
                add("SEN-N010", [src, dst, port], "medium", "low", f"Connection to port {port}: {src} -> {dst}",
                    f"Port {port} is known as: {_TOOL_PORTS[port]}.",
                    {"source_ip": src, "destination_ip": dst, "port": port, "known_as": _TOOL_PORTS[port]}, p.epoch)
        for (src, dst), packets in self._big_icmp.items():
            if len(packets) >= threshold(20, self._sensitivity):
                add("SEN-N011", [src, dst], "medium", "medium", f"Oversized ICMP traffic: {src} -> {dst}",
                    f"{len(packets)} ICMP packets carried more than 500 bytes.",
                    {"source_ip": src, "destination_ip": dst, "packets": len(packets),
                     "bytes": sum(size for _, size in packets)}, packets[0][0])
        for (src, dst, name, severity), packets in self._web.items():
            add("SEN-L004", [src, dst, name], severity, "medium", f"{name} attempt: {src} -> {dst}",
                f"{len(packets)} HTTP request(s) matched an attack pattern.",
                {"source_ip": src, "destination_ip": dst, "requests": len(packets),
                 "samples": list(dict.fromkeys(f"{p.http_method} {p.http_uri}"[:300] for p in packets))[:5]}, packets[0].epoch)
        for (src, dst, tool), packets in self._scanners.items():
            add("SEN-L006", [src, dst, tool], "medium", "high", f"{tool} scan: {src} -> {dst}",
                f"{len(packets)} HTTP request(s) used a scanner's user agent.",
                {"source_ip": src, "destination_ip": dst, "tool": tool, "requests": len(packets)}, packets[0].epoch)
        return findings


def _beacon(times: list[float], minimum: int) -> tuple[float, float] | None:
    """Return ``(interval, variation)`` if the times are evenly spaced."""
    ordered = sorted(times)
    gaps = [b - a for a, b in zip(ordered, ordered[1:]) if b - a > 1.0]  # skip retransmissions
    if len(gaps) + 1 < minimum:
        return None
    mean = statistics.fmean(gaps)
    variation = statistics.pstdev(gaps) / mean
    return (mean, variation) if mean >= 5 and variation <= 0.2 else None
