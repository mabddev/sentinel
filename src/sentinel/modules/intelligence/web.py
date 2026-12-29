"""Small HTTPS client for public threat-intelligence services."""

from __future__ import annotations

import json
import urllib.error
import urllib.request
from typing import Any

from sentinel import __version__

MAX_BYTES = 32 * 1024 * 1024


class WebError(Exception):
    """The request failed; the message can be shown to the user."""


def fetch(url: str, *, timeout: float = 30.0) -> bytes:
    """Download ``url`` and return its content."""
    if not url.startswith("https://"):
        raise WebError("Only https:// addresses are used.")
    request = urllib.request.Request(url, headers={"User-Agent": f"SENTINEL/{__version__}"})
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            data = response.read(MAX_BYTES + 1)
    except urllib.error.HTTPError as exc:
        reason = {404: "nothing is known about it", 429: "too many requests; try again later"}.get(exc.code, f"HTTP error {exc.code}")
        raise WebError(reason) from None
    except (OSError, ValueError) as exc:  # URLError and time-outs are OSErrors
        raise WebError(f"no connection ({getattr(exc, 'reason', exc)})") from None
    if len(data) > MAX_BYTES:
        raise WebError("the answer is too large")
    return data


def fetch_json(url: str, *, timeout: float = 15.0) -> Any:
    """Download and decode JSON."""
    try:
        return json.loads(fetch(url, timeout=timeout))
    except ValueError:
        raise WebError("the answer could not be read") from None
