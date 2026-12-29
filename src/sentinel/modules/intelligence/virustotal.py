"""Optional, strictly opt-in VirusTotal enrichment adapter.

Per project specification section 10 and section 13:
- No automatic external requests are ever made.
- Explicit user consent and an API key from an environment variable are required.
- Only a single normalized indicator (IP, domain, or file hash) is transmitted.
- Responses are cached locally in SQLite (``vt_cache``) with a bounded TTL.
- Requests are rate-limited with a minimum interval.

The API key is never stored in settings, the database, or logs.
"""

from __future__ import annotations

import json
import os
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Optional

from sentinel.core.database import get_connection
from sentinel.core.logging import get_logger
from sentinel.modules.network.extraction import normalize_ip

log = get_logger(__name__)

API_KEY_ENV = "SENTINEL_VT_KEY"
BASE_URL = "https://www.virustotal.com/api/v3"
DEFAULT_TTL_HOURS = 24.0
DEFAULT_MIN_INTERVAL = 15.0
MAX_RESPONSE_BYTES = 512 * 1024
_SAFE_VALUE_RE = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")


@dataclass
class EnrichmentResult:
    """Outcome of one explicit enrichment lookup."""

    indicator: str
    status: str  # ok | cached | consent_required | not_configured | error
    data: dict[str, Any] = field(default_factory=dict)
    cached: bool = False
    error: Optional[str] = None


def classify_indicator(value: str) -> Optional[tuple[str, str]]:
    """Return ``(api_endpoint, normalized_value)`` or ``None`` if unsupported."""
    candidate = value.strip().lower()
    if not candidate or not _SAFE_VALUE_RE.match(candidate):
        return None
    ip = normalize_ip(candidate)
    if ip:
        return ("ip_addresses", ip.lower())
    if len(candidate) in (32, 40, 64) and all(c in "0123456789abcdef" for c in candidate):
        return ("files", candidate)
    if "." in candidate and " " not in candidate:
        return ("domains", candidate)
    return None


class VirusTotalAdapter:
    """Manually invoked VirusTotal v3 lookup with consent, cache, and throttling."""

    def __init__(
        self,
        db_path: Path,
        *,
        api_key_env: str = API_KEY_ENV,
        base_url: str = BASE_URL,
        ttl_hours: float = DEFAULT_TTL_HOURS,
        min_interval: float = DEFAULT_MIN_INTERVAL,
    ):
        self.db_path = Path(db_path)
        self.api_key_env = api_key_env
        self.base_url = base_url.rstrip("/")
        self.ttl_hours = ttl_hours
        self.min_interval = min_interval
        self._last_request_at: Optional[float] = None

    def is_available(self) -> bool:
        return bool(os.environ.get(self.api_key_env))

    def _get_cached(self, indicator: str) -> Optional[dict[str, Any]]:
        if not self.db_path.exists():
            return None
        with get_connection(self.db_path) as conn:
            row = conn.execute(
                "SELECT response_json, cached_at FROM vt_cache WHERE indicator = ?",
                (indicator,),
            ).fetchone()
        if row is None:
            return None
        try:
            cached_at = datetime.fromisoformat(row["cached_at"])
        except ValueError:
            return None
        if datetime.now(timezone.utc) - cached_at > timedelta(hours=self.ttl_hours):
            return None
        try:
            return json.loads(row["response_json"])
        except ValueError:
            return None

    def _store_cache(self, indicator: str, data: dict[str, Any]) -> None:
        if not self.db_path.exists():
            return
        now = datetime.now(timezone.utc).isoformat()
        with get_connection(self.db_path) as conn:
            conn.execute(
                """
                INSERT INTO vt_cache (indicator, response_json, cached_at)
                VALUES (?, ?, ?)
                ON CONFLICT(indicator) DO UPDATE SET
                    response_json = excluded.response_json,
                    cached_at = excluded.cached_at
                """,
                (indicator, json.dumps(data), now),
            )

    @staticmethod
    def _summarize(payload: dict[str, Any]) -> dict[str, Any]:
        attrs = (payload.get("data") or {}).get("attributes") or {}
        stats = attrs.get("last_analysis_stats") or {}
        return {
            "malicious": stats.get("malicious", 0),
            "suspicious": stats.get("suspicious", 0),
            "harmless": stats.get("harmless", 0),
            "undetected": stats.get("undetected", 0),
            "reputation": attrs.get("reputation"),
            "last_analysis_date": attrs.get("last_analysis_date"),
        }

    def lookup(
        self,
        indicator: str,
        *,
        consent: bool = False,
        force_refresh: bool = False,
        timeout: float = 10.0,
    ) -> EnrichmentResult:
        """Look up one indicator after explicit consent. Never called automatically."""
        classified = classify_indicator(indicator)
        if classified is None:
            return EnrichmentResult(indicator=indicator, status="error", error="Unsupported or unsafe indicator format")
        endpoint, normalized = classified

        if not force_refresh:
            cached = self._get_cached(normalized)
            if cached is not None:
                return EnrichmentResult(indicator=normalized, status="cached", data=cached, cached=True)

        if not consent:
            return EnrichmentResult(
                indicator=normalized,
                status="consent_required",
                error="Explicit consent is required before sending this indicator to VirusTotal.",
            )
        key = os.environ.get(self.api_key_env)
        if not key:
            return EnrichmentResult(
                indicator=normalized,
                status="not_configured",
                error=f"Set {self.api_key_env} to enable voluntary VirusTotal enrichment.",
            )

        if self._last_request_at is not None:
            wait = self.min_interval - (time.monotonic() - self._last_request_at)
            if wait > 0:
                return EnrichmentResult(
                    indicator=normalized,
                    status="error",
                    error=f"Rate limit active; try again in {wait:.1f}s.",
                )

        url = f"{self.base_url}/{endpoint}/{urllib.parse.quote(normalized, safe='')}"
        req = urllib.request.Request(url, headers={"x-apikey": key, "Accept": "application/json"}, method="GET")
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                raw = resp.read(MAX_RESPONSE_BYTES)
                payload = json.loads(raw.decode("utf-8", errors="replace"))
            self._last_request_at = time.monotonic()
        except urllib.error.HTTPError as exc:
            return EnrichmentResult(indicator=normalized, status="error", error=f"VirusTotal HTTP {exc.code}")
        except (urllib.error.URLError, TimeoutError, OSError, ValueError) as exc:
            return EnrichmentResult(indicator=normalized, status="error", error=f"VirusTotal request failed: {exc}")

        summary = self._summarize(payload)
        self._store_cache(normalized, summary)
        return EnrichmentResult(indicator=normalized, status="ok", data=summary, cached=False)
