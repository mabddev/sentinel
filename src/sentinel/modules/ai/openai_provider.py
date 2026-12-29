"""OpenAI-compatible API AI provider for SENTINEL.

Optional provider that sends requests to an OpenAI-compatible API endpoint
only after explicit user consent.  API keys are read from an environment
variable at call time and are never stored in settings or source code.

Per project specification section 13:
- Never silently upload files or secrets
- Require consent before sending data externally
- Show which evidence was supplied; redact sensitive data
"""

from __future__ import annotations

import os
from typing import Optional

from sentinel.core.logging import get_logger
from sentinel.modules.ai.http_client import AICommunicationError, post_json
from sentinel.modules.ai.providers import SYSTEM_GUARD, AIProvider, AIProviderConfig, AIResponse
from sentinel.modules.ai.redaction import redact_sensitive_text

log = get_logger(__name__)

HYPOTHESIS_PREFIX = "[AI-generated hypothesis — not verified security evidence]\n"


class OpenAICompatibleProvider(AIProvider):
    """AI provider backed by an OpenAI-compatible API (OpenAI, Azure, etc.)."""

    provider_id = "openai-compatible"
    name = "OpenAI-Compatible API"

    def __init__(self, config: Optional[AIProviderConfig] = None):
        super().__init__(
            config
            or AIProviderConfig(
                provider_id="openai-compatible",
                name="OpenAI-Compatible API",
                base_url="https://api.openai.com/v1",
                api_key_env="SENTINEL_OPENAI_KEY",
                model="gpt-3.5-turbo",
                consent_required=True,
                local_only=False,
            )
        )

    def _api_key(self) -> Optional[str]:
        env = self.config.api_key_env if self.config else None
        return os.environ.get(env) if env else None

    def is_available(self) -> bool:
        return bool(self._api_key() and self.config and self.config.base_url)

    def get_models(self) -> list[str]:
        if not self.is_available():
            return []
        return [self.config.model] if self.config and self.config.model else []

    def generate(
        self,
        prompt: str,
        *,
        evidence_references: Optional[list[str]] = None,
        consent: bool = False,
        redact: bool = True,
    ) -> AIResponse:
        refs = list(evidence_references or [])
        model = self.config.model if self.config else None
        if not consent and self.requires_consent():
            return AIResponse(
                text="",
                provider=self.provider_id,
                model=model,
                evidence_references=refs,
                consent_obtained=False,
                redacted=redact,
            )

        key = self._api_key()
        if not key or not (self.config and self.config.base_url):
            return AIResponse(
                text="",
                provider=self.provider_id,
                model=model,
                evidence_references=refs,
                consent_obtained=False,
                redacted=redact,
                error=(
                    "Provider not configured: set base URL and API key environment variable "
                    f"({self.config.api_key_env if self.config else 'SENTINEL_OPENAI_KEY'}) "
                    "before using this external provider."
                ),
            )

        # Apply redaction to both the prompt and the explicit evidence references.
        prompt_result = redact_sensitive_text(prompt, redact=redact)
        refs_result = redact_sensitive_text(", ".join(refs), redact=redact)
        summary = sorted(set(prompt_result.summary + refs_result.summary))
        safe_refs = [r.strip() for r in refs_result.text.split(",") if r.strip()] if refs else []
        user_content = f"Prompt: {prompt_result.text[: self.config.max_prompt_chars]}"
        if safe_refs:
            user_content += "\nExplicitly supplied evidence references: " + ", ".join(safe_refs)

        url = self.config.base_url.rstrip("/") + "/chat/completions"
        payload = {
            "model": model or "gpt-3.5-turbo",
            "messages": [
                {"role": "system", "content": SYSTEM_GUARD},
                {"role": "user", "content": user_content},
            ],
            "temperature": 0.2,
            "max_tokens": 400,
        }
        try:
            data = post_json(
                url,
                payload,
                headers={"Authorization": f"Bearer {key}"},
                timeout=self.config.timeout,
            )
            choices = data.get("choices") or []
            if not choices:
                raise AICommunicationError("Provider returned no choices")
            content = choices[0].get("message", {}).get("content", "")
            if not isinstance(content, str):
                raise AICommunicationError("Provider returned non-text content")
            return AIResponse(
                text=HYPOTHESIS_PREFIX + content.strip(),
                provider=self.provider_id,
                model=data.get("model") or model,
                evidence_references=refs,
                is_hypothesis=True,
                consent_obtained=True,
                redacted=redact,
                redaction_summary=summary,
            )
        except AICommunicationError as exc:
            log.warning("OpenAI-compatible request failed: %s", exc)
            return AIResponse(
                text="",
                provider=self.provider_id,
                model=model,
                evidence_references=refs,
                consent_obtained=False,
                redacted=redact,
                redaction_summary=summary,
                error=str(exc),
            )
