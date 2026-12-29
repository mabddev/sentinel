"""Hides sensitive values before text is sent to an AI model.

Each value gets a numbered name such as ``IP-1``, and the same value always
gets the same name, so a model can still follow one address through the
evidence.  Names are turned back into real values on this computer.  Passwords
and keys are removed for good.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from typing import Any, Union

_IPV4_RE = re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w]|\.\d)")
_IPV6_RE = re.compile(r"(?<![\w:])[0-9a-fA-F:]*:[0-9a-fA-F:]*:[0-9a-fA-F.:]*(?![\w:])")
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_SECRET_ASSIGN_RE = re.compile(
    r"\b(api[_-]?key|token|password|passwd|secret|authorization|bearer)[\"']?\s*[:=]\s*"
    r"[\"']?((?:(?:bearer|basic)\s+)?[A-Za-z0-9._~+/=-]{6,})[\"']?",
    re.IGNORECASE,
)
_KEY_PATTERN_RE = re.compile(r"\b(?:sk-[A-Za-z0-9_-]{12,}|gh[pousr]_[A-Za-z0-9]{16,}|AKIA[0-9A-Z]{16})\b")
_HOME_USER_RE = re.compile(r"(/home/|C:\\{1,2}Users\\{1,2})([A-Za-z0-9._-]+)", re.IGNORECASE)
_USER_ASSIGN_RE = re.compile(
    r"\b((?:target|subject)?username|user|account|login)([\"']?\s*[:=]\s*[\"']?)([A-Za-z0-9._$-]*[A-Za-z0-9_$])", re.IGNORECASE
)
# "Failed password for invalid user admin from IP-1", "Login as root from IP-1"
_LOGIN_RE = re.compile(r"\b(for (?:invalid user )?|as )(\S+)(?= from (?:PRIVATE-)?IP-\d)", re.IGNORECASE)
_HASH_RE = re.compile(r"\b(?:[a-fA-F0-9]{32}|[a-fA-F0-9]{40}|[a-fA-F0-9]{64})\b")
_NAME_RE = re.compile(r"\b(?:PRIVATE-IP|IP|USER|EMAIL|HASH)-\d+\b")


@dataclass
class RedactionResult:
    """Text that is safe to send, and what was hidden in it."""

    text: str
    applied: bool = False
    summary: list[str] = field(default_factory=list)


class Redactor:
    """Hides values behind numbered names and remembers which is which.

    Keep one for a whole conversation, so names stay the same between messages.
    """

    def __init__(self) -> None:
        self._names: dict[tuple[str, str], str] = {}
        self._values: dict[str, str] = {}

    def _name(self, kind: str, value: str) -> str:
        key = (kind, value.lower())
        if key not in self._names:
            number = 1 + sum(1 for k, _ in self._names if k == kind)
            self._names[key] = f"{kind}-{number}"
            self._values[self._names[key]] = value
        return self._names[key]

    def hide(self, text: str) -> RedactionResult:
        """Replace sensitive values in ``text``."""
        counts: dict[str, int] = {}

        def count(label: str) -> None:
            counts[label] = counts.get(label, 0) + 1

        def secret(match: re.Match) -> str:
            count("secret")
            return f"{match.group(1)}=[REDACTED_SECRET]"

        def key(match: re.Match) -> str:
            count("key")
            return "[REDACTED_KEY]"

        def email(match: re.Match) -> str:
            count("email")
            return self._name("EMAIL", match.group())

        def address(match: re.Match) -> str:
            try:
                ip = ipaddress.ip_address(match.group())
            except ValueError:  # a version number, clock time, or MAC address
                return match.group()
            count(f"IPv{ip.version}")
            return self._name("PRIVATE-IP" if ip.is_private else "IP", match.group())

        def user(match: re.Match) -> str:
            *before, value = match.groups()
            if _NAME_RE.fullmatch(value):
                return match.group()
            count("username")
            return "".join(before) + self._name("USER", value)

        def digest(match: re.Match) -> str:
            count("hash")
            return self._name("HASH", match.group())

        for pattern, replace in (
            (_SECRET_ASSIGN_RE, secret), (_KEY_PATTERN_RE, key), (_EMAIL_RE, email), (_IPV4_RE, address),
            (_IPV6_RE, address), (_USER_ASSIGN_RE, user), (_LOGIN_RE, user), (_HOME_USER_RE, user), (_HASH_RE, digest),
        ):
            text = pattern.sub(replace, text)
        summary = [f"{label} ({n})" for label, n in sorted(counts.items())]
        return RedactionResult(text=text, applied=bool(summary), summary=summary)

    def restore(self, value: Any) -> Any:
        """Put the real values back into text, or into the arguments of an action."""
        if isinstance(value, str):
            return _NAME_RE.sub(lambda m: self._values.get(m.group(), m.group()), value)
        if isinstance(value, dict):
            return {k: self.restore(v) for k, v in value.items()}
        if isinstance(value, list):
            return [self.restore(v) for v in value]
        return value


def redact_sensitive_text(text: str, *, redact: Union[bool, Redactor] = True) -> RedactionResult:
    """Hide addresses, names, secrets, and hashes in ``text``.

    Pass a :class:`Redactor` to keep names the same over several calls, or
    False to leave the text alone.
    """
    if redact is False:
        return RedactionResult(text=text)
    return (redact if isinstance(redact, Redactor) else Redactor()).hide(text)
