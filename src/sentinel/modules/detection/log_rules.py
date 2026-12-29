"""Detection rules for imported log events."""

from __future__ import annotations

import json
import re
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Iterable, Mapping, Optional

from sentinel.models.finding import Finding
from sentinel.modules.detection.common import densest_window, iso, make_finding, threshold
from sentinel.modules.detection.patterns import SCANNER_AGENTS, match_command, match_web_attack
from sentinel.modules.logs.parsers import find_timestamp

FAILURE_WINDOW = 600.0  # seconds
MAX_TEXT = 8000
MAX_COMMAND_FINDINGS = 500

_REPEATED_RE = re.compile(r"message repeated (\d+) times: \[")
_SSH_FAIL_RE = re.compile(r"Failed \S+ for (?:invalid user )?(?P<user>\S*) from (?P<ip>[0-9a-fA-F.:]+)")
_SSH_OK_RE = re.compile(r"Accepted (?P<method>\S+) for (?P<user>\S+) from (?P<ip>[0-9a-fA-F.:]+)")
_SUDO_FAIL_RE = re.compile(r"sudo\S*:.*?(?:user=(?P<u1>\S+)|\s(?P<u2>\S+) : (?:\d+ incorrect password|user NOT in sudoers))")
_SUDO_MSG_RE = re.compile(r"^\s*(?P<user>\S+) : (?:\d+ incorrect password|user NOT in sudoers)")
_USERADD_RE = re.compile(r"new user: name=(?P<user>[^,\s]+)")
_GROUPADD_RE = re.compile(r"add '(?P<user>[^']+)' to (?:shadow )?group '(?P<group>sudo|wheel|admin|root|docker)'")
_ACCESS_RE = re.compile(
    r'(?P<ip>[0-9a-fA-F.:]+) \S+ \S+ \[[^\]]+\] "(?P<method>[A-Z]+) (?P<uri>.*?)(?: HTTP/[\d.]+)?" '
    r'(?P<status>\d{3}) \S+(?: "[^"]*" "(?P<agent>[^"]*)")?'
)
_FAIL_WORDS = re.compile(r"\b(?:fail(?:ed|ure)?|denied|invalid|incorrect)\b", re.IGNORECASE)
_OK_WORDS = re.compile(r"\b(?:accepted|success(?:ful|fully)?|logged in)\b", re.IGNORECASE)

# Windows event ID -> (rule, severity, title)
_WINDOWS_EVENTS = {
    "1102": ("SEN-L008", "high", "Windows security log was cleared"),
    "104": ("SEN-L008", "high", "Windows event log was cleared"),
    "4719": ("SEN-L009", "high", "Windows audit policy was changed"),
    "5001": ("SEN-L009", "high", "Microsoft Defender real-time protection was disabled"),
    "4720": ("SEN-L010", "medium", "Windows account created"),
    "4728": ("SEN-L011", "high", "Member added to a security group"),
    "4732": ("SEN-L011", "high", "Member added to a security group"),
    "4756": ("SEN-L011", "high", "Member added to a security group"),
    "7045": ("SEN-L012", "medium", "New service installed"),
    "4697": ("SEN-L012", "medium", "New service installed"),
    "4698": ("SEN-L012", "medium", "Scheduled task created"),
    "4740": ("SEN-L013", "medium", "Account locked out"),
}
# These numbers are only meaningful in the named channel.
_EVENT_CHANNEL = {"104": "system", "7045": "system", "5001": "defender"}
_DETAIL_FIELDS = (
    "TargetUserName", "SubjectUserName", "MemberName", "ServiceName", "ImagePath", "ServiceFileName", "TaskName", "IpAddress",
)


@dataclass
class _Event:
    """One log event reduced to what the rules need."""

    row_id: str
    time: Optional[float]
    line: Optional[int]
    source: str
    event_id: str
    ip: str
    user: str
    host: str
    message: str
    fields: dict[str, Any]
    text: str


@dataclass
class _Group:
    """Events that share a key, such as a source address."""

    times: list[float] = field(default_factory=list)
    count: int = 0
    first: Optional[_Event] = None
    users: dict[str, int] = field(default_factory=dict)
    row_ids: list[str] = field(default_factory=list)
    samples: list[str] = field(default_factory=list)

    def add(self, event: _Event, amount: int = 1, sample: str = "") -> None:
        self.count += amount
        self.first = self.first or event
        if event.time is not None:
            self.times.extend([event.time] * min(amount, 1000))
        if len(self.row_ids) < 50:
            self.row_ids.append(event.row_id)
        if sample and len(self.samples) < 5 and sample not in self.samples:
            self.samples.append(sample[:300])

    @property
    def window_count(self) -> int:
        """Most events close together, or the total when times are missing."""
        return densest_window(self.times, FAILURE_WINDOW) if len(self.times) == self.count else self.count

    @property
    def seen(self) -> dict[str, Any]:
        return {"first_seen": iso(min(self.times)), "last_seen": iso(max(self.times))} if self.times else {}


def _epoch(value: Optional[str], message: str) -> Optional[float]:
    for candidate in (value, find_timestamp(message)):
        if not candidate:
            continue
        try:
            parsed = datetime.fromisoformat(str(candidate).replace("Z", "+00:00"))
        except ValueError:
            continue
        return (parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)).timestamp()
    return None


def _normalize(row: Mapping[str, Any]) -> _Event:
    message = str(row["message"] or "")[:MAX_TEXT]
    try:
        fields = json.loads(row["source_specific"] or "{}")
    except (TypeError, ValueError):
        fields = {}
    if not isinstance(fields, dict):
        fields = {}
    extra = " ".join(str(v) for v in fields.values() if v and str(v) not in message)
    return _Event(
        row_id=str(row["id"]),
        time=_epoch(row["timestamp"], message),
        line=row["line_number"],
        source=str(row["source"] or ""),
        event_id=str(row["event_id"] or ""),
        ip=str(row["source_ip"] or ""),
        user=str(row["username"] or ""),
        host=str(row["hostname"] or ""),
        message=message,
        fields=fields,
        text=f"{message} {extra}"[:MAX_TEXT],
    )


def _login(event: _Event) -> Optional[tuple[bool, str, str, int]]:
    """Return ``(succeeded, ip, user, count)`` if the event is a login attempt."""
    if match := _SSH_FAIL_RE.search(event.message):
        repeated = _REPEATED_RE.search(event.message)
        return False, match["ip"], match["user"], int(repeated.group(1)) if repeated else 1
    if match := _SSH_OK_RE.search(event.message):
        return True, match["ip"], match["user"], 1
    if event.event_id in ("4624", "4625") and event.ip:
        return event.event_id == "4624", event.ip, event.user, 1
    if event.fields.get("event_type") == "authentication" and event.ip:
        if _FAIL_WORDS.search(event.message):
            return False, event.ip, event.user, 1
        if _OK_WORDS.search(event.message):
            return True, event.ip, event.user, 1
    return None


def detect_in_events(
    rows: Iterable[Mapping[str, Any]],
    *,
    scope: str,
    sensitivity: str = "normal",
    cancel=None,
) -> list[Finding]:
    """Run every log rule over ``rows`` from one evidence file.

    ``scope`` identifies the evidence, so repeated scans give the same IDs.
    """
    findings: list[Finding] = []
    failures: dict[str, _Group] = defaultdict(_Group)
    successes: list[tuple[str, str, _Event]] = []
    web_attacks: dict[tuple, _Group] = defaultdict(_Group)
    missing_pages: dict[str, _Group] = defaultdict(_Group)
    scanners: dict[tuple, _Group] = defaultdict(_Group)
    sudo_failures: dict[str, _Group] = defaultdict(_Group)
    root_logins: dict[str, _Group] = defaultdict(_Group)
    commands = 0

    def single(rule_id: str, event: _Event, severity: str, title: str, explanation: str, observed: dict, **kwargs) -> None:
        findings.append(
            make_finding(
                rule_id, scope, [event.row_id if event.line is None else event.line, title],
                severity=severity, confidence="high", title=title, explanation=explanation,
                observed={"hostname": event.host or None, **observed},
                timestamp=iso(event.time), record_reference=_reference(event), event_ids=[event.row_id], **kwargs,
            )
        )

    for index, row in enumerate(rows):
        if cancel and index % 500 == 0 and cancel():
            return []
        row = dict(row)
        event = _normalize(row)
        event.fields.setdefault("event_type", row.get("event_type"))

        if login := _login(event):
            succeeded, ip, user, count = login
            if succeeded:
                successes.append((ip, user, event))
                if user == "root" and ip not in ("127.0.0.1", "::1"):
                    root_logins[ip].add(event, sample=event.message)
            else:
                group = failures[ip]
                group.add(event, count, event.message)
                group.users[user or "(empty)"] = group.users.get(user or "(empty)", 0) + count

        if request := _ACCESS_RE.search(event.message):
            ip, uri, status, agent = request["ip"], request["uri"], request["status"], request["agent"] or ""
            if attack := match_web_attack(f"{uri} {agent}"):
                group = web_attacks[(ip, *attack)]
                group.add(event, sample=f"{request['method']} {uri} -> {status}")
                if status.startswith("2"):
                    group.users["answered"] = group.users.get("answered", 0) + 1
            if tool := SCANNER_AGENTS.search(agent):
                scanners[(ip, tool.group(1).lower())].add(event, sample=agent)
            if status in ("403", "404"):
                missing_pages[ip].add(event, sample=uri)
        elif (command := match_command(event.text)) and commands < MAX_COMMAND_FINDINGS:
            commands += 1
            name, severity, technique = command
            single(
                "SEN-L007", event, severity, name, "A logged command matches a pattern used in attacks.",
                {"command": event.text.strip()[:500], "username": event.user or None}, technique=technique,
            )

        known = _WINDOWS_EVENTS.get(event.event_id)
        if known and _EVENT_CHANNEL.get(event.event_id, "") in event.source.lower():
            rule_id, severity, title = known
            details = {k: str(event.fields[k])[:300] for k in _DETAIL_FIELDS if event.fields.get(k) not in (None, "", "-")}
            name = details.get("ServiceName") or details.get("TaskName") or details.get("TargetUserName")
            single(
                rule_id, event, severity, f"{title}: {name}" if name else title,
                f"Windows recorded event {event.event_id}.",
                {"event_id": event.event_id, "username": event.user or None, **details},
            )
        if match := _USERADD_RE.search(event.message):
            single("SEN-L010", event, "medium", f"Linux account created: {match['user']}", "useradd created an account.",
                   {"username": match["user"]})
        if match := _GROUPADD_RE.search(event.message):
            single("SEN-L011", event, "high", f"{match['user']} added to group {match['group']}",
                   "The account can now act as an administrator.", {"username": match["user"], "group": match["group"]})
        sudo = _SUDO_FAIL_RE.search(event.message) or (
            _SUDO_MSG_RE.match(event.message) if event.source.startswith("sudo") else None
        )
        if sudo:
            names = sudo.groupdict()
            user = names.get("user") or names.get("u1") or names.get("u2") or "unknown"
            sudo_failures[user].add(event, sample=event.message)

    # --- Rules that need the whole file ------------------------------- #
    brute_limit = threshold(8, sensitivity)
    spray_limit = threshold(6, sensitivity)
    for ip, group in failures.items():
        many_users = len(group.users) >= spray_limit and max(group.users.values()) <= brute_limit
        if group.window_count >= brute_limit or many_users:
            rule_id = "SEN-L002" if many_users else "SEN-L001"
            top = sorted(group.users.items(), key=lambda item: -item[1])[:10]
            findings.append(
                _group_finding(
                    rule_id, scope, [ip], group, "high",
                    f"{'Password spraying' if many_users else 'Password brute force'} from {ip}",
                    f"{group.count} failed logins against {len(group.users)} account(s), "
                    f"up to {group.window_count} within 10 minutes.",
                    {"source_ip": ip, "failed_logins": group.count, "accounts": dict(top)},
                )
            )

    compromise_limit = threshold(5, sensitivity)
    reported: set[tuple[str, str]] = set()
    for ip, user, event in successes:
        group = failures.get(ip)
        if group is None or (ip, user) in reported:
            continue
        # Without timestamps, fall back to the order of lines in the file.
        before = (
            sum(1 for t in group.times if 0 <= event.time - t <= 3600)
            if event.time is not None and group.times
            else (group.count if group.first and int(group.first.row_id) < int(event.row_id) else 0)
        )
        if before >= compromise_limit:
            reported.add((ip, user))
            findings.append(
                make_finding(
                    "SEN-L003", scope, [ip, user], severity="critical", confidence="medium",
                    title=f"Login as {user or 'unknown'} from {ip} after {before} failures",
                    explanation=f"{before} failed logins from this address were followed by a successful one.",
                    observed={"source_ip": ip, "username": user, "failed_before_success": before,
                              "hostname": event.host or None, "samples": [event.message[:300]]},
                    timestamp=iso(event.time), record_reference=_reference(event), event_ids=[*group.row_ids[-20:], event.row_id],
                )
            )

    for (ip, name, severity), group in web_attacks.items():
        answered = group.users.get("answered", 0)
        findings.append(
            _group_finding(
                "SEN-L004", scope, [ip, name], group, severity, f"{name} attempt from {ip}",
                f"{group.count} request(s) matched; the server answered {answered} of them with success.",
                {"source_ip": ip, "requests": group.count, "answered_with_success": answered},
                confidence="high" if answered else "medium",
            )
        )
    for ip, group in missing_pages.items():
        if group.window_count >= threshold(30, sensitivity):
            findings.append(
                _group_finding(
                    "SEN-L005", scope, [ip], group, "medium", f"Web content scanning from {ip}",
                    f"{group.count} requests were refused or not found.", {"source_ip": ip, "requests": group.count},
                )
            )
    for (ip, tool), group in scanners.items():
        findings.append(
            _group_finding(
                "SEN-L006", scope, [ip, tool], group, "medium", f"{tool} scan from {ip}",
                f"{group.count} request(s) used a scanner's user agent.",
                {"source_ip": ip, "tool": tool, "requests": group.count},
            )
        )
    for user, group in sudo_failures.items():
        if group.count >= threshold(3, sensitivity):
            findings.append(
                _group_finding(
                    "SEN-L014", scope, [user], group, "medium", f"Repeated sudo failures by {user}",
                    f"{group.count} failed attempts to run commands as administrator.",
                    {"username": user, "attempts": group.count},
                )
            )
    for ip, group in root_logins.items():
        findings.append(
            _group_finding(
                "SEN-L015", scope, [ip], group, "medium", f"Root login from {ip}",
                f"Root logged in {group.count} time(s) from this address.",
                {"source_ip": ip, "username": "root", "logins": group.count},
            )
        )
    return findings


def _reference(event: Optional[_Event]) -> Optional[str]:
    if event is None:
        return None
    return f"line:{event.line}" if event.line is not None else f"event:{event.row_id}"


def _group_finding(
    rule_id: str, scope: str, key: list, group: _Group, severity: str, title: str, explanation: str,
    observed: dict[str, Any], confidence: str = "high",
) -> Finding:
    host = group.first.host if group.first else ""
    return make_finding(
        rule_id, scope, key, severity=severity, confidence=confidence, title=title, explanation=explanation,
        observed={"hostname": host or None, **observed, **group.seen, "samples": group.samples},
        timestamp=iso(min(group.times)) if group.times else None,
        record_reference=_reference(group.first), event_ids=group.row_ids,
    )
