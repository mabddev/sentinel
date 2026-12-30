"""Joins findings into attack stories: who did what, in which order.

Findings belong together when they share an outside address, when they happen
on a computer after someone broke into it, or when an attacked computer then
misbehaves itself.
"""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Iterable, Optional

from sentinel.models.finding import Finding

FOLLOW_UP = timedelta(hours=24)  # how long after a break-in other activity still belongs to it
_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}

# ATT&CK technique -> stage of an attack
_STAGE_OF = {
    "scan": "T1595 T1046 T1018 T1087 T1082 T1083 T1033 T1016 T1049 T1069 T1135 T1057 T1482 T1201",
    "guess": "T1110",
    "exploit": "T1190 T1210 T1203 T1189 T1499",
    "enter": "T1078 T1021 T1133 T1090 T1570",
    "run": "T1059 T1047 T1204 T1202 T1566 T1106 T1105 T1569 T1218 T1127 T1220",
    "persist": "T1136 T1543 T1053 T1547 T1546 T1505 T1197 T1574 T1037 T1484",
    "rights": "T1098 T1548 T1068 T1134 T1055",
    "steal": "T1003 T1040 T1552 T1555 T1558 T1557 T1550 T1056",
    "hide": "T1070 T1562 T1027 T1036 T1112 T1564 T1140",
    "control": "T1071 T1571 T1568 T1095 T1572 T1573 T1102 T1219 T1559",
    "damage": "T1490 T1486 T1485 T1489 T1048 T1041 T1567",
}
_STAGES = {technique: stage for stage, techniques in _STAGE_OF.items() for technique in techniques.split()}
# stage -> (short label, what happened, for the summary sentence)
STAGES = {
    "scan": ("Looking around", "looked for a way in"),
    "guess": ("Guessing passwords", "guessed passwords"),
    "exploit": ("Attacking a service", "attacked a service"),
    "enter": ("Getting in", "got in"),
    "run": ("Running commands", "ran commands"),
    "persist": ("Staying in", "made sure to stay in"),
    "rights": ("Gaining rights", "gained more rights"),
    "steal": ("Stealing passwords", "went after passwords"),
    "hide": ("Hiding", "covered their tracks"),
    "control": ("Remote control", "kept a remote connection"),
    "damage": ("Doing damage", "took data or did damage"),
    "other": ("Other activity", "did something else unusual"),
}
_BREAK_IN = {"enter", "guess", "exploit"}


@dataclass
class Step:
    """One finding in a story."""

    finding: Finding
    time: datetime
    stage: str

    @property
    def label(self) -> str:
        return STAGES[self.stage][0]


@dataclass
class Story:
    """Related findings in time order."""

    who: str
    steps: list[Step]

    @property
    def severity(self) -> str:
        return max((s.finding.severity for s in self.steps), key=lambda s: _RANK.get(s, 0))

    @property
    def stages(self) -> list[str]:
        return list(dict.fromkeys(s.stage for s in self.steps))

    @property
    def title(self) -> str:
        return f"{self.who}: {len(self.steps)} findings, {self.steps[0].time:%Y-%m-%d %H:%M}"

    @property
    def summary(self) -> str:
        """Tell the story in one sentence."""
        actions = [STAGES[s][1] for s in self.stages]
        told = actions[0] if len(actions) == 1 else f"{', '.join(actions[:-1])}, then {actions[-1]}"
        return f"{self.who} {told}, over {spoken_duration(self.steps[-1].time - self.steps[0].time)}."

    def as_text(self) -> str:
        lines = [self.summary]
        lines += [f"{s.time:%Y-%m-%d %H:%M:%S} [{s.label}, {s.finding.severity}] {s.finding.title}" for s in self.steps]
        return "\n".join(lines)


def spoken_duration(length: timedelta) -> str:
    """Return a length of time in the largest fitting unit."""
    seconds = int(length.total_seconds())
    for size, name in ((86400, "day"), (3600, "hour"), (60, "minute")):
        if seconds >= size:
            number = round(seconds / size)
            return f"{number} {name}{'' if number == 1 else 's'}"
    return f"{seconds} second{'' if seconds == 1 else 's'}"


def _time(finding: Finding) -> Optional[datetime]:
    try:
        when = datetime.fromisoformat((finding.timestamp or "").replace("Z", "+00:00"))
    except ValueError:
        return None
    return when if when.tzinfo else when.replace(tzinfo=timezone.utc)


def stage_of(finding: Finding) -> str:
    technique = str(finding.observed_data.get("mitre_technique") or "").partition(".")[0]
    return _STAGES.get(technique, "other")


def build_stories(findings: Iterable[Finding]) -> list[Story]:
    """Return stories of at least two findings, the most serious first."""
    steps = [
        Step(f, when, stage_of(f)) for f in findings
        if f.status != "dismissed" and f.severity != "info" and f.category != "exposed_service" and (when := _time(f)) is not None
    ]
    steps.sort(key=lambda s: s.time)
    parent = list(range(len(steps)))

    def root(i: int) -> int:
        while parent[i] != i:
            parent[i] = parent[parent[i]]
            i = parent[i]
        return i

    def join(a: int, b: int) -> None:
        parent[root(b)] = root(a)

    by_ip: dict[str, int] = {}
    attacked: dict[str, tuple[int, datetime]] = {}  # computer that was attacked -> step
    broken_into: dict[tuple[str, str], int] = {}  # (file, computer) -> latest break-in
    by_host: dict[tuple[str, str], int] = {}  # activity without an address or break-in
    for i, step in enumerate(steps):
        f = step.finding
        ip, place = f.source_ip or "", (f.source_file or "", (f.hostname or "").lower())
        if ip:
            if ip in by_ip:
                join(by_ip[ip], i)
            elif ip in attacked and step.time - attacked[ip][1] <= FOLLOW_UP:
                join(attacked[ip][0], i)
            by_ip.setdefault(ip, i)
            if step.stage in _BREAK_IN:
                # A successful login matters more than another failed attempt.
                known = broken_into.get(place)
                if known is None or step.stage == "enter" or steps[known].stage != "enter":
                    broken_into[place] = i
            if target := f.observed_data.get("destination_ip"):
                attacked.setdefault(str(target), (i, step.time))
            continue
        for index in (broken_into.get(place), by_host.get(place)):
            if index is not None and step.time - steps[index].time <= FOLLOW_UP:
                join(index, i)
                break
        by_host[place] = i

    groups: dict[int, list[Step]] = defaultdict(list)
    for i, step in enumerate(steps):
        groups[root(i)].append(step)
    stories = [Story(_who(group), group) for group in groups.values() if len(group) > 1]
    stories.sort(key=lambda s: (_RANK.get(s.severity, 0), len(s.stages), len(s.steps)), reverse=True)
    return stories


def _who(steps: list[Step]) -> str:
    for step in steps:
        if step.finding.source_ip:
            return step.finding.source_ip
    names = [s.finding.hostname for s in steps if s.finding.hostname]
    return f"Someone on {names[0]}" if names else "Someone"
