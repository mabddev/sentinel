"""Reads Sigma rules, the community format for log detection rules.

A rule names the kind of log it is for and describes the events to look for.
Rules that need something SENTINEL cannot do are refused with the reason, so a
rule never looks active when it is not.  See https://sigmahq.io.
"""

from __future__ import annotations

import base64
import hashlib
import ipaddress
import json
import re
import zipfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Iterator, Mapping, Optional

MAX_RULE_BYTES = 256 * 1024
MAX_RULES = 20_000
LEVELS = {"informational": "info", "low": "low", "medium": "medium", "high": "high", "critical": "critical"}

# Sigma log categories -> (part of the Windows channel name, event IDs)
_SYSMON_CATEGORIES = {
    "process_creation": "1", "file_change": "2", "network_connection": "3", "sysmon_status": "4 16",
    "process_termination": "5", "driver_load": "6", "image_load": "7", "create_remote_thread": "8",
    "raw_access_thread": "9", "process_access": "10", "file_event": "11", "registry_add": "12",
    "registry_delete": "12", "registry_set": "13", "registry_rename": "14", "registry_event": "12 13 14",
    "create_stream_hash": "15", "pipe_created": "17 18", "wmi_event": "19 20 21", "dns_query": "22",
    "file_delete": "23 26", "clipboard_change": "24", "process_tampering": "25", "file_block_executable": "27",
    "file_executable_detected": "29", "sysmon_error": "255",
}
_CATEGORY_EVENTS: dict[str, list[tuple[str, frozenset]]] = {
    name: [("sysmon", frozenset(ids.split()))] for name, ids in _SYSMON_CATEGORIES.items()
}
_CATEGORY_EVENTS["process_creation"].append(("security", frozenset({"4688"})))
_CATEGORY_EVENTS["ps_module"] = [("powershell", frozenset({"4103"}))]
_CATEGORY_EVENTS["ps_script"] = [("powershell", frozenset({"4104"}))]
_CATEGORY_EVENTS["ps_classic_start"] = [("windows powershell", frozenset({"400"}))]
_CATEGORY_EVENTS["ps_classic_provider_start"] = [("windows powershell", frozenset({"600"}))]

# Sigma service names that differ from the channel name they stand for
_CHANNELS = {
    "powershell": "powershell/operational", "powershell-classic": "windows powershell",
    "windefend": "windows defender/operational", "msexchange-management": "msexchange management",
    "applocker": "applocker/", "firewall-as": "windows firewall with advanced security",
    "bits-client": "bits-client/", "ntlm": "ntlm/operational", "printservice-admin": "printservice/admin",
    "printservice-operational": "printservice/operational", "smbclient-security": "smbclient/security",
    "taskscheduler": "taskscheduler/operational", "terminalservices-localsessionmanager": "localsessionmanager/",
    "dns-server": "dns server", "wmi": "wmi-activity/", "codeintegrity-operational": "codeintegrity/operational",
    "security-mitigations": "security-mitigations/", "openssh": "openssh/", "driver-framework": "driverframeworks",
    "appxdeployment-server": "appxdeploymentserver/", "shell-core": "shell-core/", "ldap": "ldap-client/",
}
_WINDOWS_LOGS = ("security", "system", "application", "windows powershell", "setup", "microsoft-windows-")
# Security event 4688 uses other names for what Sysmon and Sigma call Image.
_ALIASES = {"image": "newprocessname", "parentimage": "parentprocessname", "user": "subjectusername"}
_AUDIT_RE = re.compile(r'(\w+)=("[^"]*"|\S+)')

Predicate = Callable[["Record"], bool]


class SigmaError(ValueError):
    """The rule cannot be used; the message says why."""


class Record:
    """One log event, as Sigma rules see it."""

    def __init__(self, fields: Mapping[str, Any], text: str, *, channel: str, event_id: str, platform: str,
                 request: Optional[Mapping[str, str]] = None):
        self.fields = {str(k).lower(): "" if v is None else str(v) for k, v in fields.items()}
        self.text = text
        self.lower_text = text.lower()
        self.channel = (self.fields.get("channel") or channel).lower()
        self.event_id = event_id or self.fields.get("eventid", "")
        self.web = request is not None
        self.windows = platform == "windows" or self.channel.startswith(_WINDOWS_LOGS)
        self.fields.setdefault("eventid", self.event_id)
        self.fields.setdefault("channel", self.channel)
        if self.event_id == "4688":
            for alias, name in _ALIASES.items():
                self.fields.setdefault(alias, self.fields.get(name, ""))
        if request is not None:
            uri = request["uri"] or ""
            self.fields.update({
                "cs-method": request["method"], "cs-uri": uri, "c-uri": uri, "cs-uri-stem": uri.partition("?")[0],
                "cs-uri-query": uri, "c-uri-query": uri.partition("?")[2], "sc-status": request["status"], "c-ip": request["ip"],
                "cs-user-agent": request["agent"] or "", "c-useragent": request["agent"] or "",
            })
        elif "msg=audit(" in text:
            for name, value in _AUDIT_RE.findall(text):
                self.fields.setdefault(name.lower(), value.strip('"'))
        self._lower: dict[str, str] = {}

    def lower(self, name: str) -> str:
        """Return a field in lower case, remembering it for the next rule."""
        value = self._lower.get(name)
        if value is None:
            value = self._lower[name] = self.fields.get(name, "").lower()
        return value


@dataclass(frozen=True)
class SigmaRule:
    """One usable rule."""

    rule_id: str
    title: str
    severity: str
    meaning: str
    technique: str
    logsource: dict[str, str] = field(hash=False)
    matches: Predicate = field(hash=False, repr=False)

    @property
    def looks_in(self) -> str:
        return " / ".join(self.logsource.values())

    def applies_to(self, record: Record) -> bool:
        """Tell whether this rule is meant for the kind of log the event is from."""
        product, category, service = (self.logsource.get(k, "").lower() for k in ("product", "category", "service"))
        channel = record.channel
        if product == "windows" and not record.windows or product == "linux" and record.windows:
            return False
        if product not in ("", "windows", "linux") and product not in channel:
            return False
        if category in ("webserver", "proxy"):
            return record.web
        if category and not any(part in channel and record.event_id in ids for part, ids in _CATEGORY_EVENTS.get(category, ())):
            return False
        if service:
            if product == "linux":
                return service in ("auth", "syslog") or service in channel or (service == "auditd" and "msg=audit(" in record.text)
            wanted = _CHANNELS.get(service, service)
            return channel == wanted if wanted in ("security", "system", "application") else wanted in channel
        return True


# ---------------------------------------------------------------------- #
# Values and modifiers
# ---------------------------------------------------------------------- #
def _to_regex(value: str) -> tuple[str, bool]:
    """Return a regular expression for a Sigma string and whether it has wildcards."""
    out, wild, index = [], False, 0
    while index < len(value):
        char = value[index]
        if char == "\\" and value[index + 1 : index + 2] in ("*", "?", "\\"):
            index += 1
            out.append(re.escape(value[index]))
        elif char in "*?":
            wild = True
            out.append(".*" if char == "*" else ".")
        else:
            out.append(re.escape(char))
        index += 1
    return "".join(out), wild


def _plain(value: str) -> str:
    return re.sub(r"\\([*?\\])", r"\1", value)


def _windash(value: str) -> list[str]:
    return list(dict.fromkeys(re.sub(r"(^|\s)[-/](?=\w)", lambda m: m.group(1) + dash, value) for dash in "-/–—―"))


def _base64_offsets(data: bytes) -> list[str]:
    """Encode ``data`` as it appears at each of the three positions in a longer text."""
    return [
        base64.b64encode(b" " * shift + data).decode()[(0, 2, 3)[shift] : (None, -3, -2)[(len(data) + shift) % 3]]
        for shift in range(3)
    ]


def _string_test(value: str, how: str, cased: bool) -> Callable[[str], bool]:
    pattern, wild = _to_regex(value if cased else value.lower())
    if wild:
        before, after = ("" if how in ("startswith", "equals") else ".*"), ("" if how in ("endswith", "equals") else ".*")
        compiled = re.compile(before + pattern + after, re.DOTALL)
        return lambda text: compiled.fullmatch(text) is not None
    plain = _plain(value if cased else value.lower())
    if how == "contains":
        return lambda text: plain in text
    if how == "startswith":
        return lambda text: text.startswith(plain)
    if how == "endswith":
        return lambda text: text.endswith(plain)
    return lambda text: text == plain


def _compile_field(key: str, values: Any) -> Predicate:
    """Compile one ``field|modifier: value`` line of a rule."""
    name, *modifiers = str(key).split("|")
    name = name.strip().lower()
    items = values if isinstance(values, list) else [values]
    how, cased, need_all, regex_flags, is_regex = "equals", False, False, 0, False
    encoded: list[Any] = items
    for modifier in modifiers:
        if modifier in ("contains", "startswith", "endswith"):
            how = modifier
        elif modifier == "all":
            need_all = True
        elif modifier == "cased":
            cased = True
        elif modifier == "re":
            is_regex = True
        elif is_regex and modifier in ("i", "m", "s"):
            regex_flags |= {"i": re.I, "m": re.M, "s": re.S}[modifier]
        elif modifier in ("wide", "utf16le", "utf16", "utf16be"):
            encoded = [_plain(str(v)).encode({"utf16be": "utf-16-be"}.get(modifier, "utf-16-le")) for v in encoded]
        elif modifier in ("base64", "base64offset"):
            raw = [v if isinstance(v, bytes) else _plain(str(v)).encode() for v in encoded]
            encoded = [x for v in raw for x in (_base64_offsets(v) if modifier == "base64offset" else [base64.b64encode(v).decode()])]
            cased = True
        elif modifier == "windash":
            encoded = [w for v in encoded for w in _windash(str(v))]
        elif modifier == "exists":
            wanted = bool(items[0])
            return lambda r: (name in r.fields) is wanted
        elif modifier == "cidr":
            try:
                networks = [ipaddress.ip_network(str(v), strict=False) for v in items]
            except ValueError as exc:
                raise SigmaError(f"invalid network: {exc}") from None
            return lambda r: _in_networks(r.fields.get(name, ""), networks)
        elif modifier in ("lt", "lte", "gt", "gte"):
            try:
                limit = float(items[0])
            except (TypeError, ValueError):
                raise SigmaError(f"'{modifier}' needs a number") from None
            return lambda r: _compare(r.fields.get(name, ""), modifier, limit)
        else:
            raise SigmaError(f"the modifier '{modifier}' is not supported")

    tests: list[Callable[[str], bool]] = []
    for value in encoded:
        if value is None or value == "":
            tests.append(lambda text: not text)
        elif is_regex:
            try:
                tests.append(lambda text, c=re.compile(str(value), regex_flags): c.search(text) is not None)
            except re.error as exc:
                raise SigmaError(f"invalid regular expression: {exc}") from None
        else:
            tests.append(_string_test(str(value), how if name else "contains", cased))
    exact = cased or is_regex
    if not name:  # words to find anywhere in the event
        read = (lambda r: r.text) if exact else (lambda r: r.lower_text)
    elif exact:
        read = lambda r: r.fields.get(name, "")  # noqa: E731
    else:
        read = lambda r: r.lower(name)  # noqa: E731
    if len(tests) == 1:
        only = tests[0]
        return lambda r: only(read(r))
    combine = all if need_all else any

    def test(record: Record) -> bool:
        text = read(record)
        return combine(t(text) for t in tests)

    return test


def _in_networks(value: str, networks: list) -> bool:
    try:
        address = ipaddress.ip_address(value.strip())
    except ValueError:
        return False
    return any(address in network for network in networks)


def _compare(value: str, how: str, limit: float) -> bool:
    try:
        number = float(value)
    except ValueError:
        return False
    return {"lt": number < limit, "lte": number <= limit, "gt": number > limit, "gte": number >= limit}[how]


# ---------------------------------------------------------------------- #
# Rule structure
# ---------------------------------------------------------------------- #
def _compile_selection(selection: Any) -> Predicate:
    if isinstance(selection, dict):
        if not selection:
            raise SigmaError("a search is empty")
        tests = [_compile_field(k, v) for k, v in selection.items()]
        return tests[0] if len(tests) == 1 else lambda r: all(t(r) for t in tests)
    if isinstance(selection, list):
        if not selection:
            raise SigmaError("a search is empty")
        options = [_compile_selection(s) if isinstance(s, (dict, list)) else _compile_field("", s) for s in selection]
        return lambda r: any(o(r) for o in options)
    return _compile_field("", selection)


def _compile_condition(text: str, selections: dict[str, Predicate]) -> Predicate:
    if "|" in text:
        raise SigmaError("counting conditions are not supported")
    tokens = re.findall(r"[()]|[^\s()]+", text)
    position = 0

    def peek() -> str:
        return tokens[position].lower() if position < len(tokens) else ""

    def take() -> str:
        nonlocal position
        if position >= len(tokens):
            raise SigmaError("the condition is incomplete")
        position += 1
        return tokens[position - 1]

    def expression() -> Predicate:
        parts = [conjunction()]
        while peek() == "or":
            take()
            parts.append(conjunction())
        return parts[0] if len(parts) == 1 else lambda r: any(p(r) for p in parts)

    def conjunction() -> Predicate:
        parts = [term()]
        while peek() == "and":
            take()
            parts.append(term())
        return parts[0] if len(parts) == 1 else lambda r: all(p(r) for p in parts)

    def term() -> Predicate:
        token = take()
        if token.lower() == "not":
            inner = term()
            return lambda r: not inner(r)
        if token == "(":
            inner = expression()
            if take() != ")":
                raise SigmaError("a bracket is not closed in the condition")
            return inner
        if peek() == "of" and (token.isdigit() or token.lower() in ("all", "any")):
            take()
            name = take()
            pattern = "[^_].*" if name.lower() == "them" else re.escape(name).replace(r"\*", ".*")
            chosen = [p for n, p in selections.items() if re.fullmatch(pattern, n)]
            if not chosen:
                raise SigmaError(f"the condition names an unknown search '{name}'")
            if token.lower() == "all":
                return lambda r: all(p(r) for p in chosen)
            needed = int(token) if token.isdigit() else 1
            return lambda r: sum(1 for p in chosen if p(r)) >= needed if needed > 1 else any(p(r) for p in chosen)
        if token not in selections:
            raise SigmaError(f"the condition names an unknown search '{token}'")
        return selections[token]

    result = expression()
    if position != len(tokens):
        raise SigmaError(f"unexpected '{tokens[position]}' in the condition")
    return result


def compile_rule(document: Any) -> SigmaRule:
    """Turn a decoded rule into a :class:`SigmaRule`, or raise :class:`SigmaError`."""
    if not isinstance(document, dict) or not document.get("title"):
        raise SigmaError("not a Sigma rule")
    if "correlation" in document:
        raise SigmaError("correlation rules are not supported")
    detection, logsource = document.get("detection"), document.get("logsource")
    if not isinstance(detection, dict) or not detection.get("condition") or not isinstance(logsource, dict):
        raise SigmaError("the detection or logsource section is missing")
    source = {k: str(logsource[k]) for k in ("product", "category", "service") if logsource.get(k)}
    category = source.get("category", "").lower()
    if category and category not in _CATEGORY_EVENTS and category not in ("webserver", "proxy"):
        raise SigmaError(f"logs of the kind '{category}' are not supported")
    if not source:
        raise SigmaError("the rule does not say which logs it is for")
    selections = {str(k): _compile_selection(v) for k, v in detection.items() if k not in ("condition", "timeframe")}
    conditions = detection["condition"] if isinstance(detection["condition"], list) else [detection["condition"]]
    compiled = [_compile_condition(str(c), selections) for c in conditions]
    techniques = [str(t)[7:].upper() for t in document.get("tags") or [] if re.fullmatch(r"attack\.t\d{4}(?:\.\d{3})?", str(t).lower())]
    false_alarms = [str(x) for x in document.get("falsepositives") or [] if str(x).lower() not in ("unknown", "none", "unlikely")]
    meaning = " ".join(str(document.get("description") or "Matches a community rule.").split())[:1000]
    if false_alarms:
        meaning += f" Known false alarms: {'; '.join(false_alarms)[:500]}"
    uid = str(document.get("id") or hashlib.sha256(json.dumps(document, default=str).encode()).hexdigest())
    return SigmaRule(
        rule_id=f"SEN-S-{uid.replace('-', '')[:12]}",
        title=str(document["title"])[:200],
        severity=LEVELS.get(str(document.get("level") or "medium").lower(), "medium"),
        meaning=meaning,
        technique=techniques[0] if techniques else "",
        logsource=source,
        matches=compiled[0] if len(compiled) == 1 else lambda r: any(c(r) for c in compiled),
    )


def read_rule_files(path: Path) -> Iterator[tuple[str, Any]]:
    """Yield ``(name, document or SigmaError)`` for a rule file, folder, or ZIP archive."""
    import yaml  # needed only here; the web app gets rules that are already converted

    loader = getattr(yaml, "CSafeLoader", yaml.SafeLoader)
    for name, text in _rule_texts(path):
        try:
            documents = [d for d in yaml.load_all(text, Loader=loader) if d is not None]
        except (yaml.YAMLError, ValueError, RecursionError) as exc:
            yield name, SigmaError(f"invalid YAML: {' '.join(str(exc).split())[:200]}")
            continue
        for document in documents:
            yield name, document


def _rule_texts(path: Path) -> Iterator[tuple[str, bytes]]:
    if path.is_dir():
        files = sorted(p for p in path.rglob("*") if p.suffix.lower() in (".yml", ".yaml") and p.is_file())
        for file in files[:MAX_RULES]:
            with file.open("rb") as f:
                yield str(file.relative_to(path)), f.read(MAX_RULE_BYTES)
    elif zipfile.is_zipfile(path):
        with zipfile.ZipFile(path) as archive:
            names = [n for n in archive.namelist() if n.lower().endswith((".yml", ".yaml"))]
            for name in names[:MAX_RULES]:
                with archive.open(name) as f:  # read in memory; nothing is unpacked to disk
                    yield name, f.read(MAX_RULE_BYTES)
    else:
        with path.open("rb") as f:
            yield path.name, f.read(MAX_RULE_BYTES)
