"""Detection rules for imported log events."""

from __future__ import annotations

import json
import re
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timezone
from functools import partial
from typing import Any, Iterable, Mapping, Optional, Union

from sentinel.models.finding import Finding
from sentinel.modules.detection.common import Rule, densest_window, iso, make_finding, threshold
from sentinel.modules.detection.host_rules import match_snapshot
from sentinel.modules.detection.patterns import SCANNER_AGENTS, match_command, match_web_attack
from sentinel.modules.detection.rulebook import RuleSet
from sentinel.modules.detection.screen import EventScreen, Hint, worth_checking
from sentinel.modules.detection.tool_rules import risky_service, suricata_alert
from sentinel.modules.detection.unusual import LoginHabits, ProgramHabits
from sentinel.modules.detection.windows_common import Match
from sentinel.modules.detection.windows_rules import event_severity, match_windows
from sentinel.modules.logs import fast
from sentinel.modules.logs.parsers import find_timestamp
from sentinel.modules.logs.parsers.snapshot_parser import SOURCE as SNAPSHOT

FAILURE_WINDOW = 600.0  # seconds
MAX_TEXT = 8000
MAX_COMMAND_FINDINGS = 500

_REPEATED_RE = re.compile(r"message repeated (\d+) times: \[")
_SSH_FAIL_RE = re.compile(r"Failed \S+ for (?:invalid user )?(?P<user>\S*) from (?P<ip>[0-9a-fA-F.:]+)")
_SSH_OK_RE = re.compile(r"Accepted (?P<method>\S+) for (?P<user>\S+) from (?P<ip>[0-9a-fA-F.:]+)")
_SUDO_FAIL_RE = re.compile(r"sudo\S*:.*?(?:user=(?P<u1>\S+)|\s(?P<u2>\S+) : (?:\d+ incorrect password|user NOT in sudoers))")
_SUDO_MSG_RE = re.compile(r"^\s*(?P<user>\S+) : (?:\d+ incorrect password|user NOT in sudoers)")
_PAM_FAIL_RE = re.compile(r"authentication failure;.*\brhost=(?P<ip>\S+)(?:\s+user=(?P<user>\S+))?")
_SQL_CLIENT_RE = re.compile(r"\[CLIENT: (?P<ip>[0-9a-fA-F.:]+)\]")
_USERADD_RE = re.compile(r"new user: name=(?P<user>[^,\s]+)")
_GROUPADD_RE = re.compile(r"add '(?P<user>[^']+)' to (?:shadow )?group '(?P<group>sudo|wheel|admin|root|docker)'")
_ACCESS_RE = re.compile(
    r'(?P<ip>[0-9a-fA-F.:]+) \S+ \S+ \[[^\]]+\] "(?P<method>[A-Z]+) (?P<uri>.*?)(?: HTTP/[\d.]+)?" '
    r'(?P<status>\d{3}) \S+(?: "[^"]*" "(?P<agent>[^"]*)")?'
)
_FAIL_WORDS = re.compile(r"\b(?:fail(?:ed|ure)?|denied|invalid|incorrect)\b", re.IGNORECASE)
_OK_WORDS = re.compile(r"\b(?:accepted|success(?:ful|fully)?|logged in)\b", re.IGNORECASE)

# A message that matches none of these, and no command or web request, needs no closer look
_MESSAGES = (_SSH_FAIL_RE, _SSH_OK_RE, _PAM_FAIL_RE, _USERADD_RE, _GROUPADD_RE, _SUDO_FAIL_RE, _SUDO_MSG_RE)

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
class LogEvent:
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
    platform: str = ""


@dataclass
class _Group:
    """Events that share a key, such as a source address."""

    times: list[float] = field(default_factory=list)
    count: int = 0
    first: Optional[LogEvent] = None
    users: dict[str, int] = field(default_factory=dict)
    row_ids: list[str] = field(default_factory=list)
    samples: list[str] = field(default_factory=list)

    def add(self, event: LogEvent, amount: int = 1, sample: str = "") -> None:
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


def _normalize(row: Mapping[str, Any]) -> LogEvent:
    message = str(row["message"] or "")[:MAX_TEXT]
    try:
        fields = json.loads(row["source_specific"] or "{}")
    except (TypeError, ValueError):
        fields = {}
    if not isinstance(fields, dict):
        fields = {}
    extra = " ".join(str(v) for v in fields.values() if v and str(v) not in message)
    return LogEvent(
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
        platform=str(row["platform"] or "") if "platform" in row else "",
    )


def _login(event: LogEvent) -> Optional[tuple[bool, str, str, int]]:
    """Return ``(succeeded, ip, user, count)`` if the event is a login attempt."""
    if match := _SSH_FAIL_RE.search(event.message):
        repeated = _REPEATED_RE.search(event.message)
        return False, match["ip"], match["user"], int(repeated.group(1)) if repeated else 1
    if match := _SSH_OK_RE.search(event.message):
        return True, match["ip"], match["user"], 1
    if event.event_id == "18456" and (match := _SQL_CLIENT_RE.search(event.text)):
        return False, match["ip"], str(event.fields.get("Data1") or ""), 1
    if event.event_id == "4771" and event.ip:
        return False, event.ip.removeprefix("::ffff:"), event.user, 1
    if event.event_id in ("4624", "4625") and event.ip:
        return event.event_id == "4624", event.ip, event.user, 1
    if event.fields.get("event_type") == "authentication" and event.ip:
        if _FAIL_WORDS.search(event.message):
            return False, event.ip, event.user, 1
        if _OK_WORDS.search(event.message):
            return True, event.ip, event.user, 1
    return None


def login_of(row: Mapping[str, Any]) -> Optional[tuple[bool, str, str, int, Optional[float], str]]:
    """Return ``(succeeded, ip, user, count, time, host)`` if a stored event is a login attempt."""
    event = _normalize(row)
    event.fields.setdefault("event_type", row.get("event_type"))
    login = _login(event)
    return (*login, event.time, event.host) if login else None


def detect_in_events(
    rows: Iterable[Mapping[str, Any]],
    *,
    scope: str,
    sensitivity: str = "normal",
    cancel=None,
    rules: Optional[RuleSet] = None,
) -> list[Finding]:
    """Run every log rule over ``rows`` from one evidence file.

    ``scope`` identifies the evidence, so repeated scans give the same IDs.
    """
    rules = rules or RuleSet()
    detector = LogDetector(scope, sensitivity, rules)
    if rules.screen is None and fast.available():
        rules.screen = EventScreen(rules.sigma, _MESSAGES, _ACCESS_RE, [*((number, _EVENT_CHANNEL.get(number, "")) for number in _WINDOWS_EVENTS), ("18456", "")])
    screen = rules.screen if fast.available() else None
    for index, (row, hint) in enumerate(worth_checking(screen, rows, everything=bool(rules.custom), cancel=cancel)):
        if cancel and index % 500 == 0 and cancel():
            return []
        detector.add_row(row, hint)
    return [] if cancel and cancel() else detector.findings()


class LogDetector:
    """Runs the log rules event by event.

    :meth:`findings` can be asked at any time, so a log that is still being
    written can be checked as it grows.
    """

    def __init__(self, scope: str, sensitivity: str = "normal", rules: Optional[RuleSet] = None):
        self._scope = scope
        self._sensitivity = sensitivity
        self._rules = rules or RuleSet()
        self._matcher = self._rules.matcher()
        self._singles: list[Finding] = []  # findings that need only one event
        self._commands = 0
        self._failures: dict[str, _Group] = defaultdict(_Group)
        self._pam_failures: dict[str, _Group] = defaultdict(_Group)
        self._windows: dict[tuple[str, str], tuple[Match, _Group]] = {}
        self._successes: list[tuple[str, str, LogEvent]] = []
        self._web_attacks: dict[tuple, _Group] = defaultdict(_Group)
        self._missing_pages: dict[str, _Group] = defaultdict(_Group)
        self._scanners: dict[tuple, _Group] = defaultdict(_Group)
        self._sudo_failures: dict[str, _Group] = defaultdict(_Group)
        self._root_logins: dict[str, _Group] = defaultdict(_Group)
        self._alerts: dict[tuple, _Group] = defaultdict(_Group)
        self._habits = LoginHabits()
        self._programs = ProgramHabits()

    def _single(self, rule_id: str, event: LogEvent, severity: str, title: str, explanation: str, observed: dict, confidence: str = "high", **kwargs) -> None:
        self._singles.append(
            make_finding(
                rule_id, self._scope, [event.row_id if event.line is None else event.line, title],
                severity=severity, confidence=confidence, title=title, explanation=explanation,
                observed={"hostname": event.host or None, **observed},
                timestamp=iso(event.time), record_reference=_reference(event), event_ids=[event.row_id], **kwargs,
            )
        )

    def add_row(self, row: Mapping[str, Any], hint: Hint = True) -> None:
        """Take one stored event into account.  ``hint`` tells which Sigma rules to try."""
        row = dict(row)
        event = _normalize(row)
        event.fields.setdefault("event_type", row.get("event_type"))

        if event.event_id == "4688" or (event.event_id == "1" and "sysmon" in event.source.lower()):
            path = str(event.fields.get("Image") or event.fields.get("NewProcessName") or "")
            if why := self._programs.add(event.host, path, event.time):
                name = path.replace("/", "\\").rpartition("\\")[2]
                user = str(event.fields.get("User") or event.fields.get("SubjectUserName") or "")
                self._single("SEN-L030", event, "low", f"{name} ran for the first time", why, {"program": path, "username": user}, confidence="low")

        if login := _login(event):
            succeeded, ip, user, count = login
            if succeeded:
                self._successes.append((ip, user, event))
                for title, why in self._habits.add(user, ip, event.time):
                    self._single("SEN-L029", event, "low", title, why, {"source_ip": ip, "username": user}, confidence="low")
                if user == "root" and ip not in ("127.0.0.1", "::1"):
                    self._root_logins[ip].add(event, sample=event.message)
            else:
                group = self._failures[ip]
                group.add(event, count, event.message)
                group.users[user or "(empty)"] = group.users.get(user or "(empty)", 0) + count

        elif match := _PAM_FAIL_RE.search(event.message):
            group = self._pam_failures[match["ip"]]
            group.add(event, sample=event.message)
            group.users[match["user"] or "(unknown)"] = group.users.get(match["user"] or "(unknown)", 0) + 1

        request = _ACCESS_RE.search(event.message)
        if request:
            ip, uri, status, agent = request["ip"], request["uri"], request["status"], request["agent"] or ""
            if attack := match_web_attack(f"{uri} {agent}"):
                group = self._web_attacks[(ip, *attack)]
                group.add(event, sample=f"{request['method']} {uri} -> {status}")
                if status.startswith("2"):
                    group.users["answered"] = group.users.get("answered", 0) + 1
            if tool := SCANNER_AGENTS.search(agent):
                self._scanners[(ip, tool.group(1).lower())].add(event, sample=agent)
            if status in ("403", "404"):
                self._missing_pages[ip].add(event, sample=uri)
        elif (command := match_command(event.text)) and self._commands < MAX_COMMAND_FINDINGS:
            self._commands += 1
            name, severity, technique = command
            self._single(
                "SEN-L007", event, severity, name, "A logged command matches a pattern used in attacks.",
                {"command": event.text.strip()[:500], "username": event.user or None}, technique=technique,
            )

        known = _WINDOWS_EVENTS.get(event.event_id)
        if known and _EVENT_CHANNEL.get(event.event_id, "") in event.source.lower():
            rule_id, severity, title = known
            details = {k: str(event.fields[k])[:300] for k in _DETAIL_FIELDS if event.fields.get(k) not in (None, "", "-")}
            name = details.get("ServiceName") or details.get("TaskName") or details.get("TargetUserName")
            self._add_windows(event, Match(
                rule_id, event_severity(event, severity), f"{title}: {name}" if name else title,
                f"Windows recorded event {event.event_id}.", None,
                {"event_id": event.event_id, "username": event.user or None, **details},
            ))
        elif match := match_windows(event):
            self._add_windows(event, match)
        if match := _USERADD_RE.search(event.message):
            self._single("SEN-L010", event, "medium", f"Linux account created: {match['user']}", "useradd created an account.",
                         {"username": match["user"]})
        if match := _GROUPADD_RE.search(event.message):
            self._single("SEN-L011", event, "high", f"{match['user']} added to group {match['group']}",
                         "The account can now act as an administrator.", {"username": match["user"], "group": match["group"]})
        sudo = _SUDO_FAIL_RE.search(event.message) or (
            _SUDO_MSG_RE.match(event.message) if event.source.startswith("sudo") else None
        )
        if sudo:
            names = sudo.groupdict()
            user = names.get("user") or names.get("u1") or names.get("u2") or "unknown"
            self._sudo_failures[user].add(event, sample=event.message)
        if alert := suricata_alert(event.fields):
            self._alerts[(event.ip, row.get("destination_ip") or "", *alert)].add(event)
        if service := risky_service(event.fields):
            address, port = row.get("destination_ip") or event.host, event.fields["port"]
            self._single("SEN-L028", event, "medium", f"{service} is reachable on {address}", f"Nmap found port {port} open.",
                         {"address": address, "port": port, "program": event.fields.get("program")})
        if event.source == SNAPSHOT:
            for match in match_snapshot(event):
                self._add_windows(event, match)
        self._matcher.add(event, request, _Group, hint)

    def _add_windows(self, event: LogEvent, match: Match) -> None:
        """Join events that show the same thing into one finding."""
        _first, group = self._windows.setdefault((match.rule_id, match.title), (match, _Group()))
        group.add(event)

    def findings(self) -> list[Finding]:
        """Return the findings for all events so far."""
        findings = list(self._singles)
        group_finding = partial(_group_finding, scope=self._scope)

        # --- Rules that need the whole file ------------------------------- #
        brute_limit = threshold(8, self._sensitivity)
        spray_limit = threshold(6, self._sensitivity)
        # sshd also writes a "Failed password" line, so count its PAM lines only without one.
        failures = {**self._pam_failures, **self._failures}
        for ip, group in failures.items():
            many_users = len(group.users) >= spray_limit and max(group.users.values()) <= brute_limit
            if group.window_count >= brute_limit or many_users:
                rule_id = "SEN-L002" if many_users else "SEN-L001"
                top = sorted(group.users.items(), key=lambda item: -item[1])[:10]
                findings.append(
                    group_finding(
                        rule_id, [ip], group, "high",
                        f"{'Password spraying' if many_users else 'Password brute force'} from {ip}",
                        f"{group.count} failed logins against {len(group.users)} account(s), "
                        f"up to {group.window_count} within 10 minutes.",
                        {"source_ip": ip, "failed_logins": group.count, "accounts": dict(top)},
                    )
                )

        compromise_limit = threshold(5, self._sensitivity)
        reported: set[tuple[str, str]] = set()
        for ip, user, event in self._successes:
            group = self._failures.get(ip)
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
                        "SEN-L003", self._scope, [ip, user], severity="critical", confidence="medium",
                        title=f"Login as {user or 'unknown'} from {ip} after {before} failures",
                        explanation=f"{before} failed logins from this address were followed by a successful one.",
                        observed={"source_ip": ip, "username": user, "failed_before_success": before,
                                  "hostname": event.host or None, "samples": [event.message[:300]]},
                        timestamp=iso(event.time), record_reference=_reference(event), event_ids=[*group.row_ids[-20:], event.row_id],
                    )
                )

        for (ip, name, severity), group in self._web_attacks.items():
            answered = group.users.get("answered", 0)
            findings.append(
                group_finding(
                    "SEN-L004", [ip, name], group, severity, f"{name} attempt from {ip}",
                    f"{group.count} request(s) matched; the server answered {answered} of them with success.",
                    {"source_ip": ip, "requests": group.count, "answered_with_success": answered},
                    confidence="high" if answered else "medium",
                )
            )
        for ip, group in self._missing_pages.items():
            if group.window_count >= threshold(30, self._sensitivity):
                findings.append(
                    group_finding(
                        "SEN-L005", [ip], group, "medium", f"Web content scanning from {ip}",
                        f"{group.count} requests were refused or not found.", {"source_ip": ip, "requests": group.count},
                    )
                )
        for (ip, tool), group in self._scanners.items():
            findings.append(
                group_finding(
                    "SEN-L006", [ip, tool], group, "medium", f"{tool} scan from {ip}",
                    f"{group.count} request(s) used a scanner's user agent.",
                    {"source_ip": ip, "tool": tool, "requests": group.count},
                )
            )
        for (rule_id, title), (match, group) in self._windows.items():
            times = f" It happened {group.count} times." if group.count > 1 else ""
            findings.append(
                group_finding(
                    rule_id, [group.first.row_id if group.first.line is None else group.first.line, title], group, match.severity, title,
                    match.explanation + times, {**match.observed, "events": group.count}, technique=match.technique,
                )
            )
        for user, group in self._sudo_failures.items():
            if group.count >= threshold(3, self._sensitivity):
                findings.append(
                    group_finding(
                        "SEN-L014", [user], group, "medium", f"Repeated sudo failures by {user}",
                        f"{group.count} failed attempts to run commands as administrator.",
                        {"username": user, "attempts": group.count},
                    )
                )
        for ip, group in self._root_logins.items():
            findings.append(
                group_finding(
                    "SEN-L015", [ip], group, "medium", f"Root login from {ip}",
                    f"Root logged in {group.count} time(s) from this address.",
                    {"source_ip": ip, "username": "root", "logins": group.count},
                )
            )
        for (ip, target, signature, severity, technique, category), group in self._alerts.items():
            findings.append(
                group_finding(
                    "SEN-L027", [ip, target, signature], group, severity, f"Suricata: {signature}",
                    f"{group.count} alert(s) for traffic from {ip or 'unknown'} to {target or 'unknown'}.",
                    {"source_ip": ip or None, "destination_ip": target or None, "alerts": group.count, "kind": category or None},
                    confidence="medium", technique=technique,
                )
            )
        findings += self._matcher.finish(group_finding)
        return self._rules.keep(findings)


def _reference(event: Optional[LogEvent]) -> Optional[str]:
    if event is None:
        return None
    return f"line:{event.line}" if event.line is not None else f"event:{event.row_id}"


def _group_finding(
    rule_id: Union[str, Rule], key: list, group: _Group, severity: str, title: str, explanation: str,
    observed: dict[str, Any], confidence: str = "high", *, scope: str, technique: Optional[tuple[str, str]] = None,
) -> Finding:
    host = group.first.host if group.first else ""
    return make_finding(
        rule_id, scope, key, severity=severity, confidence=confidence, title=title, explanation=explanation,
        observed={"hostname": host or None, **observed, **group.seen, "samples": group.samples},
        timestamp=iso(min(group.times)) if group.times else None,
        record_reference=_reference(group.first), event_ids=group.row_ids, technique=technique,
    )
