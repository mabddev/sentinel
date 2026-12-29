"""Optional, strictly opt-in VirusTotal enrichment adapter.

Per project specification section 10 and section 13:
- No automatic external requests are ever made.
- Explicit user consent and an API key are required.
- Only normalized indicators (IP, domain, URL, or file hash) are transmitted.
  Files are hashed locally and never uploaded.
- Responses are cached locally in SQLite (``vt_cache``) with a bounded TTL.
- Requests are rate-limited with a minimum interval.

The API key is never stored in settings, the database, or logs.
"""

from __future__ import annotations

import base64
import hashlib
import json
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable, Iterable, Optional

from sentinel.core.database import get_connection
from sentinel.core.logging import get_logger
from sentinel.core.session_keys import get_key
from sentinel.modules.network.extraction import normalize_ip

log = get_logger(__name__)

API_KEY_ENV = "SENTINEL_VT_KEY"
BASE_URL = "https://www.virustotal.com/api/v3"
DEFAULT_TTL_HOURS = 24.0
DEFAULT_MIN_INTERVAL = 15.0
MAX_RESPONSE_BYTES = 8 * 1024 * 1024  # reports list every engine's result
_KEY_REJECTED = "VirusTotal rejected the API key."
_QUOTA = "VirusTotal quota reached; try again later."
_SAFE_VALUE_RE = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")


@dataclass
class EnrichmentResult:
    """Outcome of one explicit enrichment lookup."""

    indicator: str
    status: str  # ok | cached | not_found | consent_required | not_configured | error
    data: dict[str, Any] = field(default_factory=dict)
    cached: bool = False
    error: Optional[str] = None

    @property
    def verdict(self) -> str:
        """Plain-language result.  A clean score does not prove safety."""
        if self.status == "not_found":
            return "Unknown to VirusTotal"
        if self.status not in ("ok", "cached"):
            return "No result"
        malicious = self.data.get("malicious") or 0
        if malicious >= 3:
            return "Malicious"
        if malicious or self.data.get("suspicious"):
            return "Suspicious"
        return "No detections"


def hash_file(path: Path) -> str:
    """Return a file's SHA-256 so it can be looked up without uploading it."""
    digest = hashlib.sha256()
    with Path(path).open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def classify_indicator(value: str) -> Optional[tuple[str, str]]:
    """Return ``(api_endpoint, normalized_value)`` or ``None`` if unsupported."""
    value = value.strip()
    if value.lower().startswith(("http://", "https://")):
        if len(value) > 2000 or any(c.isspace() or not c.isprintable() for c in value):
            return None
        try:
            return ("urls", value) if urllib.parse.urlsplit(value).hostname else None
        except ValueError:
            return None
    candidate = value.lower()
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
        return bool(get_key(self.api_key_env))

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
        """Keep the fields an analyst needs from a full report."""
        attrs = (payload.get("data") or {}).get("attributes") or {}
        stats = attrs.get("last_analysis_stats") or {}
        results = attrs.get("last_analysis_results") or {}
        engines = {
            name: str(r.get("result") or r.get("category"))
            for name, r in results.items()
            if isinstance(r, dict) and r.get("category") in ("malicious", "suspicious")
        }
        summary = {
            "malicious": stats.get("malicious", 0),
            "suspicious": stats.get("suspicious", 0),
            "harmless": stats.get("harmless", 0),
            "undetected": stats.get("undetected", 0),
            "reputation": attrs.get("reputation"),
            "last_analysis_date": attrs.get("last_analysis_date"),
        }
        details = {
            "threat_label": (attrs.get("popular_threat_classification") or {}).get("suggested_threat_label"),
            "name": attrs.get("meaningful_name") or attrs.get("title"),
            "file_type": attrs.get("type_description"),
            "file_size": attrs.get("size"),
            "country": attrs.get("country"),
            "network_owner": attrs.get("as_owner"),
            "asn": attrs.get("asn"),
            "registrar": attrs.get("registrar"),
            "created": attrs.get("creation_date"),
            "first_submitted": attrs.get("first_submission_date"),
            "tags": (attrs.get("tags") or [])[:20],
            "detected_by": dict(sorted(engines.items())[:60]),
        }
        return {**summary, **{k: v for k, v in details.items() if v not in (None, "", [], {})}}

    def seconds_until_ready(self) -> float:
        """Return how long the request limit still applies."""
        if self._last_request_at is None:
            return 0.0
        return max(0.0, self.min_interval - (time.monotonic() - self._last_request_at))

    def lookup_many(
        self,
        indicators: Iterable[str],
        *,
        consent: bool = False,
        cancel: Optional[Callable[[], bool]] = None,
    ) -> list[EnrichmentResult]:
        """Look up several indicators, pausing to respect the request limit."""
        results: list[EnrichmentResult] = []
        for indicator in dict.fromkeys(i.strip() for i in indicators if i.strip()):
            result = self.lookup(indicator)  # without consent this only reads the cache
            if consent and result.status == "consent_required":
                while (wait := self.seconds_until_ready()) > 0 and not (cancel and cancel()):
                    time.sleep(min(wait, 0.25))
                if cancel and cancel():
                    break
                result = self.lookup(indicator, consent=True)
            results.append(result)
            if result.status == "not_configured" or result.error in (_KEY_REJECTED, _QUOTA):
                break  # every later request would fail the same way
        return results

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
        key = get_key(self.api_key_env)
        if not key:
            return EnrichmentResult(
                indicator=normalized,
                status="not_configured",
                error=f"Enter an API key, or set the {self.api_key_env} environment variable.",
            )

        wait = self.seconds_until_ready()
        if wait > 0:
            return EnrichmentResult(
                indicator=normalized, status="error", error=f"Rate limit active; try again in {wait:.1f}s."
            )

        if endpoint == "urls":
            identifier = base64.urlsafe_b64encode(normalized.encode()).decode().rstrip("=")
        else:
            identifier = urllib.parse.quote(normalized, safe="")
        req = urllib.request.Request(
            f"{self.base_url}/{endpoint}/{identifier}",
            headers={"Accept": "application/json"},
            method="GET",
        )
        req.add_unredirected_header("X-apikey", key)
        self._last_request_at = time.monotonic()  # failed requests count too
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                raw = resp.read(MAX_RESPONSE_BYTES)
                payload = json.loads(raw.decode("utf-8", errors="replace"))
        except urllib.error.HTTPError as exc:
            if exc.code == 404:
                return EnrichmentResult(indicator=normalized, status="not_found")
            error = {401: _KEY_REJECTED, 429: _QUOTA}.get(exc.code, f"VirusTotal HTTP {exc.code}")
            return EnrichmentResult(indicator=normalized, status="error", error=error)
        except (urllib.error.URLError, TimeoutError, OSError, ValueError) as exc:
            return EnrichmentResult(indicator=normalized, status="error", error=f"VirusTotal request failed: {exc}")

        summary = self._summarize(payload)
        self._store_cache(normalized, summary)
        return EnrichmentResult(indicator=normalized, status="ok", data=summary, cached=False)
