"""Bounded HTTP JSON helper for optional AI providers.

No automatic requests are made by SENTINEL; this helper is only called from
``AIProvider.generate()`` after explicit user consent.
"""

from __future__ import annotations

import json
import urllib.error
import urllib.request
from typing import Optional

DEFAULT_TIMEOUT = 15.0
MAX_RESPONSE_BYTES = 512 * 1024


class AICommunicationError(Exception):
    """Raised when an AI provider endpoint cannot be reached or returns an error."""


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
    body = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=body,
        headers={"Content-Type": "application/json", **(headers or {})},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read(MAX_RESPONSE_BYTES)
    except urllib.error.HTTPError as exc:
        raise AICommunicationError(f"HTTP {exc.code} from {url}") from exc
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise AICommunicationError(f"Could not reach {url}: {exc}") from exc
    try:
        parsed = json.loads(raw.decode("utf-8", errors="replace"))
    except ValueError as exc:
        raise AICommunicationError("Provider returned invalid JSON") from exc
    if not isinstance(parsed, dict):
        raise AICommunicationError("Provider response was not a JSON object")
    return parsed
