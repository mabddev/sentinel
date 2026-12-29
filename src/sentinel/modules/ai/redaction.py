"""Sensitive-data redaction for optional AI provider requests.

Per project specification section 13: never silently upload secrets, offer
redaction and local-only modes, and show which evidence was supplied.
Redaction replaces sensitive tokens with category markers before any prompt
is transmitted; originals are never included in the returned summary.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field

_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_IPV6_RE = re.compile(r"(?<![\w:])[0-9a-fA-F:]*:[0-9a-fA-F:]*:[0-9a-fA-F.:]*(?![\w:])")
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_SECRET_ASSIGN_RE = re.compile(
    r"\b(api[_-]?key|token|password|passwd|secret|authorization|bearer)\s*[:=]\s*"
    r"[\"']?([A-Za-z0-9._~+/=-]{6,})[\"']?",
    re.IGNORECASE,
)
_KEY_PATTERN_RE = re.compile(r"\b(?:sk-[A-Za-z0-9_-]{12,}|gh[pousr]_[A-Za-z0-9]{16,}|AKIA[0-9A-Z]{16})\b")
_HOME_USER_RE = re.compile(r"(?:/home/|C:\\Users\\)([A-Za-z0-9._-]+)", re.IGNORECASE)
_USER_ASSIGN_RE = re.compile(
    r"\b(username|user|account|login)\s*[:=]\s*([A-Za-z0-9._-]+)", re.IGNORECASE
)
_HASH_RE = re.compile(r"\b(?:[a-fA-F0-9]{32}|[a-fA-F0-9]{40}|[a-fA-F0-9]{64})\b")


@dataclass
class RedactionResult:
    """Result of redacting text before an external or local AI request."""

    text: str
    applied: bool = False
    summary: list[str] = field(default_factory=list)


def redact_sensitive_text(text: str, *, redact: bool = True) -> RedactionResult:
    """Redact IPs, emails, secrets, home-directory usernames, and hashes.

    Returns a :class:`RedactionResult` with the redacted text and a summary
    of replacement categories (never the original values).
    """
    if not redact:
        return RedactionResult(text=text, applied=False, summary=[])

    counts: dict[str, int] = {}
    out = text

    def _sub(pattern: re.Pattern, marker: str, label: str, repl: str | None = None) -> None:
        nonlocal out
        out, n = pattern.subn(repl if repl is not None else marker, out)
        if n:
            counts[label] = counts.get(label, 0) + n

    _sub(_SECRET_ASSIGN_RE, None, "secret", lambda m: f"{m.group(1)}=[REDACTED_SECRET]")
    _sub(_KEY_PATTERN_RE, "[REDACTED_KEY]", "key")
    _sub(_EMAIL_RE, "[REDACTED_EMAIL]", "email")
    _sub(_IPV4_RE, "[REDACTED_IP]", "IPv4")
    def _hide_ipv6(match: re.Match) -> str:
        try:
            ipaddress.IPv6Address(match.group())
        except ValueError:  # a clock time or MAC address
            return match.group()
        counts["IPv6"] = counts.get("IPv6", 0) + 1
        return "[REDACTED_IP]"

    out = _IPV6_RE.sub(_hide_ipv6, out)
    _sub(_USER_ASSIGN_RE, None, "username", lambda m: f"{m.group(1)}=[REDACTED_USER]")
    _sub(_HOME_USER_RE, None, "username", lambda m: m.group(0).replace(m.group(1), "[REDACTED_USER]"))
    _sub(_HASH_RE, "[REDACTED_HASH]", "hash")

    summary = [f"{label} ({n})" for label, n in sorted(counts.items())]
    return RedactionResult(text=out, applied=bool(summary), summary=summary)
