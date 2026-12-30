"""The user's own detection rules, imported Sigma rules, and exceptions."""

from __future__ import annotations

import ipaddress
import json
import tempfile
import re
import uuid
from collections import Counter
from dataclasses import asdict, dataclass, field, replace
from datetime import datetime, timezone
from pathlib import Path
from typing import TYPE_CHECKING, Any, Callable, Iterable, Mapping, Optional, Union

from sentinel.core.database import get_connection
from sentinel.core.logging import get_logger
from sentinel.models.finding import Finding
from sentinel.modules.detection.common import RULES, Rule, densest_window
from sentinel.modules.intelligence.web import fetch
from sentinel.modules.detection.sigma import Record, SigmaError, SigmaRule, compile_rule, read_rule_files

if TYPE_CHECKING:
    from sentinel.modules.detection.log_rules import LogEvent

log = get_logger(__name__)

# Community rules, fetched when the user asks for them
SIGMA_URL = "https://github.com/SigmaHQ/sigma/releases/latest/download/sigma_all_rules.zip"
HAYABUSA_URL = "https://github.com/Yamato-Security/hayabusa-rules/archive/refs/heads/main.zip"
_HAYABUSA_OWN = re.compile(r"(?:^|[\\/])hayabusa[\\/](?!temp[\\/])")  # its archive also holds a copy of the Sigma rules

SEVERITIES = ("critical", "high", "medium", "low", "info")
RULE_FIELDS = {
    "text": "Anywhere in the event", "message": "Message", "source_ip": "Source address", "username": "User name",
    "hostname": "Computer name", "event_id": "Event ID", "source": "Log name",
}
MATCH_TYPES = {"contains": "contains", "equals": "is exactly", "regex": "matches the pattern"}
GROUP_FIELDS = {"source_ip": "address", "username": "user name", "hostname": "computer", "": "whole file"}
EXCEPTION_FIELDS = {"source_ip": "Source address or network", "username": "User name", "hostname": "Computer name", "title": "Words in the title"}


@dataclass
class CustomRule:
    """A rule the user made in the app."""

    name: str
    severity: str = "medium"
    field: str = "text"
    match: str = "contains"
    value: str = ""
    count: int = 1
    minutes: int = 10
    group_by: str = "source_ip"
    rule_id: str = ""

    def __post_init__(self) -> None:
        self.rule_id = self.rule_id or f"SEN-C-{uuid.uuid4().hex[:8]}"

    def problem(self) -> Optional[str]:
        """Explain what is wrong with the rule, or return None."""
        if not self.name.strip():
            return "Give the rule a name."
        if not self.value.strip():
            return "Enter the text to look for."
        if self.match == "regex":
            try:
                re.compile(self.value)
            except re.error as exc:
                return f"The pattern is not valid: {exc}"
        if self.field not in RULE_FIELDS or self.match not in MATCH_TYPES or self.group_by not in GROUP_FIELDS:
            return "Choose one of the listed options."
        return None

    def test(self) -> Callable[["LogEvent"], bool]:
        names = {"source_ip": "ip", "username": "user", "hostname": "host"}
        attribute, wanted = names.get(self.field, self.field), self.value.lower()
        if self.match == "regex":
            pattern = re.compile(self.value, re.IGNORECASE)
            return lambda e: pattern.search(getattr(e, attribute)) is not None
        if self.match == "equals":
            return lambda e: getattr(e, attribute).lower() == wanted
        return lambda e: wanted in getattr(e, attribute).lower()

    def as_rule(self) -> Rule:
        times = f", {self.count} times in {self.minutes} minutes" if self.count > 1 else ""
        meaning = f"Your own rule: {RULE_FIELDS[self.field].lower()} {MATCH_TYPES[self.match]} '{self.value}'{times}."
        return Rule(self.rule_id, self.name, "custom_rule", "", "", "logs", meaning)


@dataclass(frozen=True)
class ExceptionEntry:
    """Findings to leave out.  Without a value, the whole rule is off."""

    rule_id: str = ""  # empty: every rule
    field: str = ""
    value: str = ""
    note: str = ""
    entry_id: int = 0

    def problem(self) -> Optional[str]:
        if not self.value.strip():
            return "Enter the value to ignore."
        if self.field not in EXCEPTION_FIELDS:
            return "Choose what the value is."
        if self.field == "source_ip":
            try:
                ipaddress.ip_network(self.value.strip(), strict=False)
            except ValueError:
                return "Enter an address such as 10.0.0.5, or a network such as 10.0.0.0/24."
        return None

    def covers(self, finding: Union[Finding, Mapping[str, Any]]) -> bool:
        """Tell whether ``finding`` should be left out."""
        get = finding.get if isinstance(finding, Mapping) else lambda name: getattr(finding, name)
        if self.rule_id and self.rule_id != get("detection_rule"):
            return False
        if not self.value:
            return bool(self.rule_id)
        actual, wanted = str(get(self.field) or "").strip().lower(), self.value.strip().lower()
        if not actual:
            return False
        if self.field == "source_ip":
            try:
                return ipaddress.ip_address(actual) in ipaddress.ip_network(wanted, strict=False)
            except ValueError:
                return False
        return wanted in actual if self.field == "title" else wanted == actual


@dataclass
class ImportResult:
    """What happened to each rule in an import."""

    added: int = 0
    refused: Counter = field(default_factory=Counter)  # reason -> number of rules

    def summary(self) -> str:
        text = f"{self.added} Sigma rules imported."
        if self.refused:
            reasons = "; ".join(f"{n} × {reason}" for reason, n in self.refused.most_common(4))
            text += f" {sum(self.refused.values())} could not be used: {reasons}."
        return text


@dataclass
class RuleSet:
    """The extra rules in force, ready to run."""

    custom: list[CustomRule] = field(default_factory=list)
    sigma: list[SigmaRule] = field(default_factory=list)
    exceptions: list[ExceptionEntry] = field(default_factory=list)
    screen: Any = field(default=None, repr=False)  # made at the first scan

    def is_off(self, rule_id: str) -> bool:
        return any(e.rule_id == rule_id and not e.value for e in self.exceptions)

    def keep(self, findings: list[Finding]) -> list[Finding]:
        """Drop the findings that an exception covers."""
        return [f for f in findings if not any(e.covers(f) for e in self.exceptions)] if self.exceptions else findings

    def matcher(self) -> "RuleMatcher":
        return RuleMatcher(self)


class _Shelf:
    """The rules for one kind of event, found by the program or file that they name."""

    def __init__(self, rules: list[SigmaRule]):
        self._always = [r for r in rules if r.needs is None]
        self._named: dict[str, dict[str, list[SigmaRule]]] = {}
        for rule in rules:
            for name, values in (rule.needs or {}).items():
                for value in values:
                    self._named.setdefault(name, {}).setdefault(value, []).append(rule)

    def for_event(self, record: Record) -> Iterable[SigmaRule]:
        found: dict[str, SigmaRule] = {}
        for name, rules in self._named.items():
            for rule in rules.get(record.last_part(name), ()):
                found[rule.rule_id] = rule
        return [*self._always, *found.values()]


class RuleMatcher:
    """Runs a :class:`RuleSet` over events one at a time."""

    def __init__(self, rules: RuleSet):
        self._custom = [(r, r.test()) for r in rules.custom if not rules.is_off(r.rule_id)]
        self._all = rules.sigma
        self._sigma = [r for r in rules.sigma if not rules.is_off(r.rule_id)]
        self._off = {r.rule_id for r in rules.sigma} - {r.rule_id for r in self._sigma}
        self._for_source: dict[tuple, _Shelf] = {}
        self._custom_hits: dict[tuple, Any] = {}
        self._sigma_hits: dict[tuple, Any] = {}

    def add(self, event: "LogEvent", request: Optional[Mapping[str, str]], new_group: Callable[[], Any],
            hint: Union[bool, list[int]] = True) -> None:
        """Test one event.  ``new_group`` makes the object that collects matches.

        ``hint`` lists the numbers of the only Sigma rules that could match, if that is known.
        """
        for rule, test in self._custom:
            if test(event):
                names = {"source_ip": event.ip, "username": event.user, "hostname": event.host}
                value = names.get(rule.group_by, "")
                group = self._custom_hits.get((rule.rule_id, value))
                if group is None:
                    group = self._custom_hits[(rule.rule_id, value)] = new_group()
                group.add(event, sample=event.message)
        if not self._sigma or not hint:
            return
        record = Record(event.fields, event.text, channel=event.source, event_id=event.event_id,
                        platform=event.platform, request=request)
        for rule in self._likely(record, event.text) if hint is True else [self._all[n] for n in hint]:  # type: ignore[union-attr]
            if rule.rule_id not in self._off and rule.matches(record):
                group = self._sigma_hits.get((rule.rule_id, event.host))
                if group is None:
                    group = self._sigma_hits[(rule.rule_id, event.host)] = new_group()
                group.add(event, sample=event.text)

    def _likely(self, record: Record, text: str) -> Iterable[SigmaRule]:
        key = (record.windows, record.channel, record.event_id, record.web, "msg=audit(" in text)
        shelf = self._for_source.get(key)
        if shelf is None:
            if len(self._for_source) > 5000:
                self._for_source.clear()
            shelf = self._for_source[key] = _Shelf([r for r in self._sigma if r.applies_to(record)])
        return shelf.for_event(record)

    def finish(self, make: Callable[..., Finding]) -> list[Finding]:
        """Return the findings so far.  ``make`` builds one from a group."""
        findings = []
        for rule, _test in self._custom:
            for (rule_id, value), group in self._custom_hits.items():
                if rule_id != rule.rule_id:
                    continue
                timed = len(group.times) == group.count
                peak = densest_window(group.times, rule.minutes * 60) if timed else group.count
                if peak < rule.count:
                    continue
                observed = {rule.group_by: value} if rule.group_by and value else {}
                findings.append(make(
                    rule.as_rule(), [value], group, rule.severity, f"{rule.name}{f': {value}' if value else ''}",
                    f"{group.count} event(s) matched your rule.", {**observed, "matches": group.count},
                ))
        by_id = {r.rule_id: r for r in self._sigma}
        for (rule_id, host), group in self._sigma_hits.items():
            rule = by_id[rule_id]
            first = group.first
            as_rule = Rule(rule.rule_id, rule.title, "sigma_rule", rule.technique, _TECHNIQUES.get(rule.technique, ""), "logs", rule.meaning)
            findings.append(make(
                as_rule, [host], group, rule.severity, rule.title, f"{group.count} event(s) matched this Sigma rule.",
                {"matches": group.count, "source_ip": first.ip or None, "username": first.user or None}, confidence="medium",
            ))
        return findings


_TECHNIQUES = {r.technique: r.technique_name for r in RULES.values()}


class RuleBook:
    """Stores the user's rules and exceptions in the database."""

    def __init__(self, db_path: Path):
        self.db_path = Path(db_path)

    def load(self) -> RuleSet:
        """Read and compile everything."""
        rules = RuleSet()
        if not self.db_path.exists():
            return rules
        with get_connection(self.db_path) as conn:
            rows = conn.execute("SELECT rule_id, kind, definition FROM detection_rules ORDER BY title").fetchall()
            for e in conn.execute("SELECT * FROM detection_exceptions ORDER BY id"):
                rules.exceptions.append(ExceptionEntry(e["rule_id"], e["field"], e["value"], e["note"], e["id"]))
        for row in rows:
            try:
                definition = json.loads(row["definition"])
                if row["kind"] == "sigma":
                    rules.sigma.append(replace(compile_rule(definition), rule_id=row["rule_id"]))
                else:
                    rules.custom.append(CustomRule(**definition))
            except (ValueError, TypeError):
                log.warning("Stored rule %s cannot be used", row["rule_id"])
        return rules

    def save_custom(self, rule: CustomRule) -> None:
        if problem := rule.problem():
            raise ValueError(problem)
        with get_connection(self.db_path) as conn:
            self._store(conn, rule.rule_id, "custom", rule.name, rule.severity, asdict(rule))

    def import_sigma(self, path: Path, cancel=None, only: Optional[re.Pattern] = None) -> ImportResult:
        """Add the rules from a file, folder, or ZIP archive; ``only`` limits the file names."""
        result = ImportResult()
        accepted: dict[str, tuple] = {}
        with get_connection(self.db_path) as conn:
            taken = {r["rule_id"]: json.loads(r["definition"]).get("id") for r in conn.execute("SELECT rule_id, definition FROM detection_rules WHERE kind = 'sigma'")}
        for name, document in read_rule_files(path):
            if only and not only.search(name):
                continue
            if cancel and cancel():
                return ImportResult()
            try:
                if isinstance(document, SigmaError):
                    raise document
                if isinstance(document, dict) and document.get("status") in ("deprecated", "unsupported"):
                    raise SigmaError("the rule is marked as outdated")
                rule = compile_rule(document)
                if rule.severity == "info" or "noisy" in rule.title.lower() or rule.title == "Proc Access":
                    raise SigmaError("the rule describes normal activity")
            except SigmaError as exc:
                result.refused[str(exc)] += 1
                continue
            # A few rules begin with the same letters in their number, so the later one keeps the whole number
            rule_id, number = rule.rule_id, document.get("id")
            if number and taken.setdefault(rule_id, number) != number:
                rule_id = f"SEN-S-{str(number).replace('-', '')}"
            accepted[rule_id] = (rule_id, "sigma", rule.title, rule.severity, document)
        with get_connection(self.db_path) as conn:
            conn.execute("BEGIN")
            try:
                for entry in accepted.values():
                    self._store(conn, *entry)
                conn.execute("COMMIT")
            except BaseException:
                if conn.in_transaction:
                    conn.execute("ROLLBACK")
                raise
        result.added = len(accepted)
        return result

    def download_sigma(self, cancel=None) -> ImportResult:
        """Fetch the rules of the Sigma and Hayabusa projects and add them."""
        total = ImportResult()
        # Both first, so a failed download leaves the rules as they were
        archives = [(fetch(url, timeout=60), only) for url, only in ((SIGMA_URL, None), (HAYABUSA_URL, _HAYABUSA_OWN))]
        for data, only in archives:
            with tempfile.TemporaryDirectory() as folder:
                path = Path(folder) / "rules.zip"
                path.write_bytes(data)
                result = self.import_sigma(path, cancel=cancel, only=only)
            total.added += result.added
            total.refused.update(result.refused)
        return total

    @staticmethod
    def _store(conn, rule_id: str, kind: str, title: str, severity: str, definition: dict) -> None:
        conn.execute(
            "INSERT OR REPLACE INTO detection_rules (rule_id, kind, title, severity, definition, created_at) VALUES (?, ?, ?, ?, ?, ?)",
            (rule_id, kind, title, severity, json.dumps(definition, default=str), datetime.now(timezone.utc).isoformat()),
        )

    def remove_rules(self, rule_ids: list[str]) -> None:
        with get_connection(self.db_path) as conn:
            conn.execute("BEGIN")
            for rule_id in rule_ids:
                conn.execute("DELETE FROM detection_rules WHERE rule_id = ?", (rule_id,))
                conn.execute("DELETE FROM detection_exceptions WHERE rule_id = ?", (rule_id,))
                conn.execute("DELETE FROM findings WHERE detection_rule = ? AND status = 'new' AND note = ''", (rule_id,))
            conn.execute("COMMIT")

    def turn_rule(self, rule_id: str, on: bool) -> None:
        """Switch a rule on or off."""
        with get_connection(self.db_path) as conn:
            conn.execute("DELETE FROM detection_exceptions WHERE rule_id = ? AND value = ''", (rule_id,))
        if not on:
            self._add(ExceptionEntry(rule_id=rule_id))

    def add_exception(self, entry: ExceptionEntry) -> int:
        """Save an exception and remove unreviewed findings it covers.  Returns how many."""
        if problem := entry.problem():
            raise ValueError(problem)
        return self._add(entry)

    def _add(self, entry: ExceptionEntry) -> int:
        with get_connection(self.db_path) as conn:
            conn.execute("BEGIN")
            conn.execute(
                "INSERT INTO detection_exceptions (rule_id, field, value, note, created_at) VALUES (?, ?, ?, ?, ?)",
                (entry.rule_id, entry.field, entry.value.strip(), entry.note, datetime.now(timezone.utc).isoformat()),
            )
            covered = []
            for row in conn.execute(
                "SELECT finding_id, detection_rule, title, observed_data FROM findings WHERE status = 'new' AND detection_rule LIKE 'SEN-%'"
            ):
                observed = json.loads(row["observed_data"] or "{}")
                if entry.covers({**observed, "title": row["title"], "detection_rule": row["detection_rule"]}):
                    covered.append((row["finding_id"],))
            conn.executemany("DELETE FROM findings WHERE finding_id = ?", covered)
            conn.execute("COMMIT")
        return len(covered)

    def remove_exception(self, entry_id: int) -> None:
        with get_connection(self.db_path) as conn:
            conn.execute("DELETE FROM detection_exceptions WHERE id = ?", (entry_id,))
