"""OpenAI-compatible API AI provider for SENTINEL.

Optional provider that sends requests to an OpenAI-compatible API endpoint.
Requires explicit user consent before sending any data externally.

Per project specification section 13:
- Never silently upload files or secrets
- Require consent before sending data externally
- Show which evidence was supplied to the provider
"""

from __future__ import annotations

import os
from typing import Optional

from sentinel.core.logging import get_logger
from sentinel.modules.ai.providers import AIProvider, AIProviderConfig, AIResponse

log = get_logger(__name__)


class OpenAICompatibleProvider(AIProvider):
    """AI provider backed by an OpenAI-compatible API (OpenAI, Azure, etc.)."""

    provider_id = "openai-compatible"
    name = "OpenAI-Compatible API"

    def __init__(self, config: Optional[AIProviderConfig] = None):
        super().__init__(config)
        self._api_key: Optional[str] = None
        if config and config.api_key_env:
            self._api_key = os.environ.get(config.api_key_env)

    def is_available(self) -> bool:
        return bool(self._api_key and self.config and self.config.base_url)

    def get_models(self) -> list[str]:
        if not self.is_available():
            return []
        # Return common models; actual list would come from the API.
        return ["gpt-3.5-turbo", "gpt-4", "gpt-4-turbo"]

    def generate(
        self,
        prompt: str,
        *,
        evidence_references: Optional[list[str]] = None,
        consent: bool = False,
        redact: bool = True,
    ) -> AIResponse:
        if not consent and self.requires_consent():
            return AIResponse(
                text="",
                provider=self.provider_id,
                model=self.config.model if self.config else None,
                evidence_references=evidence_references or [],
                consent_obtained=False,
                redacted=redact,
            )

        # In a real implementation, this would call the OpenAI-compatible API.
        # For now, return a placeholder that clearly indicates AI-generated
        # content is not verified security evidence.
        ai_text = (
            "[AI-generated response — not verified security evidence]\n"
            f"Prompt: {prompt[:200]}...\n"
            f"Evidence references: {evidence_references or []}\n"
            "This response is a hypothesis for human review, not a confirmed incident."
        )

        return AIResponse(
            text=ai_text,
            provider=self.provider_id,
            model=self.config.model if self.config else None,
            evidence_references=evidence_references or [],
            consent_obtained=True,
            redacted=redact,
            is_hypothesis=True,
        )

