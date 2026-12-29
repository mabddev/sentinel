"""Hosted AI providers that use the OpenAI chat-completions format.

:class:`HostedProvider` holds the rules every hosted provider must follow:
no request without consent, redaction first, and API keys that are read when
needed and never stored.  Subclasses only describe their wire format.
"""

from __future__ import annotations

import urllib.parse
from typing import Optional, Union

from sentinel.core.logging import get_logger
from sentinel.core.session_keys import get_key
from sentinel.modules.ai.http_client import AICommunicationError, get_json, post_json
from sentinel.modules.ai.providers import SYSTEM_GUARD, AIProvider, AIProviderConfig, AIResponse
from sentinel.modules.ai.redaction import Redactor, redact_sensitive_text

log = get_logger(__name__)

HYPOTHESIS_PREFIX = "[AI-generated hypothesis — not verified security evidence]\n"
LOOPBACK_HOSTS = {"localhost", "127.0.0.1", "::1"}
MAX_OUTPUT_TOKENS = 4096


def endpoint_problem(url: str, *, local_only: bool) -> Optional[str]:
    """Explain why ``url`` must not receive data, or return None if it is fine."""
    parsed = urllib.parse.urlsplit(url)
    loopback = (parsed.hostname or "").lower() in LOOPBACK_HOSTS
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        return "The endpoint must be an http:// or https:// address."
    if local_only and not loopback:
        return "Local-only guard: this provider's endpoint must be on localhost/127.0.0.1."
    if parsed.scheme == "http" and not loopback:
        return "Refusing to send an API key over unencrypted http://. Use https://."
    return None


class HostedProvider(AIProvider):
    """Consent, redaction, and error handling shared by all hosted providers."""

    def _api_key(self) -> Optional[str]:
        return get_key(self.config.api_key_env) if self.config else None

    def _needs_key(self) -> bool:
        return not self.is_local_only()

    def is_available(self) -> bool:
        if not self.config or not self.config.base_url:
            return False
        if self._needs_key():
            return bool(self._api_key())
        try:  # a local server: available means it answers
            self.fetch_models(timeout=2.0)
            return True
        except AICommunicationError:
            return False

    def get_models(self) -> list[str]:
        if not (self.config and self.config.model and self._api_key()):
            return []
        return [self.config.model]

    def fetch_models(self, timeout: float = 15.0) -> list[str]:
        """Ask the provider which models this key can use.  Sends no evidence."""
        base = (self.config.base_url or "").rstrip("/") if self.config else ""
        problem = endpoint_problem(base, local_only=self.is_local_only())
        if problem:
            raise AICommunicationError(problem)
        key = self._api_key()
        if self._needs_key() and not key:
            raise AICommunicationError("Provider not configured: enter an API key first.")
        return sorted(self._list_models(base, key or "", timeout))

    def generate(
        self,
        prompt: str,
        *,
        evidence_references: Optional[list[str]] = None,
        consent: bool = False,
        redact: Union[bool, Redactor] = True,
    ) -> AIResponse:
        refs = list(evidence_references or [])
        model = self.config.model if self.config else None

        def failed(error: Optional[str], summary: Optional[list[str]] = None) -> AIResponse:
            return AIResponse(
                text="", provider=self.provider_id, model=model, evidence_references=refs,
                consent_obtained=False, redacted=bool(redact), redaction_summary=summary or [], error=error,
            )

        if not consent and self.requires_consent():
            return failed(None)
        key = self._api_key()
        if not self.config or not self.config.base_url or (self._needs_key() and not key):
            env = self.config.api_key_env if self.config else None
            return failed(
                f"Provider not configured: enter an API key, or set the {env or 'API key'} environment variable."
            )
        base = self.config.base_url.rstrip("/")
        problem = endpoint_problem(base, local_only=self.is_local_only())
        if problem:
            return failed(problem)
        if not model:
            return failed("Choose a model first (use Load models to list them).")

        # Apply redaction to both the prompt and the explicit evidence references.
        prompt_result = redact_sensitive_text(prompt, redact=redact)
        refs_result = redact_sensitive_text(", ".join(refs), redact=redact)
        summary = sorted(set(prompt_result.summary + refs_result.summary))
        content = f"Prompt: {prompt_result.text[: self.config.max_prompt_chars]}"
        safe_refs = [r.strip() for r in refs_result.text.split(",") if r.strip()]
        if safe_refs:
            content += "\nExplicitly supplied evidence references: " + ", ".join(safe_refs)

        try:
            text, used_model = self._complete(base, key or "", model, content)
        except AICommunicationError as exc:
            log.warning("%s request failed: %s", self.name, exc)
            return failed(str(exc), summary)
        return AIResponse(
            text=HYPOTHESIS_PREFIX + text.strip(),
            provider=self.provider_id,
            model=used_model or model,
            evidence_references=refs,
            is_hypothesis=True,
            consent_obtained=True,
            redacted=bool(redact),
            redaction_summary=summary,
        )

    # --- wire format, implemented by subclasses ------------------------ #
    def _complete(self, base: str, key: str, model: str, content: str) -> tuple[str, Optional[str]]:
        """Send one request and return ``(answer, model that answered)``."""
        raise NotImplementedError

    def _list_models(self, base: str, key: str, timeout: float) -> list[str]:
        raise NotImplementedError


class OpenAICompatibleProvider(HostedProvider):
    """Any service with an OpenAI-style ``/chat/completions`` endpoint."""

    provider_id = "openai-compatible"
    name = "OpenAI (or compatible)"

    def __init__(self, config: Optional[AIProviderConfig] = None):
        super().__init__(
            config
            or AIProviderConfig(
                provider_id="openai-compatible",
                name="OpenAI (or compatible)",
                base_url="https://api.openai.com/v1",
                api_key_env="SENTINEL_OPENAI_KEY",
                model="gpt-6.1-terra",
                timeout=120.0,
            )
        )
        self.provider_id = self.config.provider_id
        self.name = self.config.name

    @staticmethod
    def _headers(key: str) -> dict[str, str]:
        return {"Authorization": f"Bearer {key}"} if key else {}

    def _complete(self, base: str, key: str, model: str, content: str) -> tuple[str, Optional[str]]:
        # OpenAI's newer models reject max_tokens; other services may not know the new name.
        openai = urllib.parse.urlsplit(base).hostname == "api.openai.com"
        payload = {
            "model": model,
            "messages": [
                {"role": "system", "content": SYSTEM_GUARD},
                {"role": "user", "content": content},
            ],
            "max_completion_tokens" if openai else "max_tokens": MAX_OUTPUT_TOKENS,
        }
        data = post_json(f"{base}/chat/completions", payload, headers=self._headers(key), timeout=self.config.timeout)
        choices = data.get("choices") or []
        if not choices:
            raise AICommunicationError("Provider returned no choices")
        text = (choices[0].get("message") or {}).get("content")
        if not isinstance(text, str) or not text.strip():
            raise AICommunicationError("Provider returned no text")
        return text, data.get("model")

    def _list_models(self, base: str, key: str, timeout: float) -> list[str]:
        data = get_json(f"{base}/models", headers=self._headers(key), timeout=timeout)
        return [m["id"] for m in data.get("data") or [] if isinstance(m, dict) and m.get("id")]
