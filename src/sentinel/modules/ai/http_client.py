"""Bounded HTTP JSON helpers for optional AI providers.

No automatic requests are made by SENTINEL; these helpers are only called
after an explicit action by the user.
"""

from __future__ import annotations

import json
import urllib.error
import urllib.request
from typing import Optional

DEFAULT_TIMEOUT = 15.0
MAX_RESPONSE_BYTES = 8 * 1024 * 1024
_HINTS = {
    401: "check the API key",
    403: "the key is not allowed to do this",
    404: "check the endpoint and model name",
    429: "rate limit or quota reached; try again later",
}


class AICommunicationError(Exception):
    """Raised when an AI provider endpoint cannot be reached or returns an error."""


def _request(url: str, data: Optional[bytes], headers: Optional[dict[str, str]]) -> urllib.request.Request:
    req = urllib.request.Request(url, data=data, method="GET" if data is None else "POST")
    if data is not None:
        req.add_header("Content-Type", "application/json")
    for name, value in (headers or {}).items():
        # Not repeated after a redirect, which could lead to another host.
        req.add_unredirected_header(name, value)
    return req


def _error_detail(exc: urllib.error.HTTPError) -> str:
    """Return the provider's own error message, if it sent one."""
    try:
        body = json.loads(exc.read(64 * 1024).decode("utf-8", errors="replace"))
        error = body.get("error", body)
        message = error.get("message") if isinstance(error, dict) else error
        return str(message)[:300] if message else ""
    except Exception:
        return ""


def _send(req: urllib.request.Request, timeout: float) -> dict:
    url = req.full_url
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read(MAX_RESPONSE_BYTES)
    except urllib.error.HTTPError as exc:
        parts = [f"HTTP {exc.code} from {url}", _HINTS.get(exc.code, ""), _error_detail(exc)]
        raise AICommunicationError(" - ".join(p for p in parts if p)) from exc
    except (urllib.error.URLError, TimeoutError, OSError, ValueError) as exc:
        raise AICommunicationError(f"Could not reach {url}: {exc}") from exc
    try:
        parsed = json.loads(raw.decode("utf-8", errors="replace"))
    except ValueError as exc:
        raise AICommunicationError("Provider returned invalid JSON") from exc
    if not isinstance(parsed, dict):
        raise AICommunicationError("Provider response was not a JSON object")
    return parsed


def post_json(
    url: str,
    payload: dict,
    *,
    headers: Optional[dict[str, str]] = None,
    timeout: float = DEFAULT_TIMEOUT,
) -> dict:
    """POST JSON to ``url`` and return the parsed JSON response.

    Raises :class:`AICommunicationError` on transport, HTTP, or JSON errors.
    """
    return _send(_request(url, json.dumps(payload).encode("utf-8"), headers), timeout)


def get_json(url: str, *, headers: Optional[dict[str, str]] = None, timeout: float = DEFAULT_TIMEOUT) -> dict:
    """GET ``url`` and return the parsed JSON response."""
    return _send(_request(url, None, headers), timeout)
