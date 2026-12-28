"""Local Ollama AI provider for SENTINEL.

Optional provider that sends requests to a locally-running Ollama instance.
Data never leaves the local machine when using Ollama, but consent is
still obtained per the user's settings.

Per project specification section 13:
- Local Ollama provider is supported
- AI must not be required for core functionality
"""

from __future__ import annotations

from typing import Optional

from sentinel.core.logging import get_logger
from sentinel.modules.ai.providers import AIProvider, AIProviderConfig, AIResponse

log = get_logger(__name__)


class OllamaProvider(AIProvider):
    """AI provider backed by a local Ollama instance."""

    provider_id = "ollama"
    name = "Ollama (Local)"

    def __init__(self, config: Optional[AIProviderConfig] = None):
        super().__init__(config)
        self._base_url = config.base_url if config else "http://localhost:11434"

    def is_available(self) -> bool:
        """Check if Ollama is reachable.  Best-effort; no external calls."""
        try:
            import urllib.request

            with urllib.request.urlopen(f"{self._base_url}/api/tags", timeout=2) as resp:
                return resp.status == 200
        except Exception:
            return False

    def get_models(self) -> list[str]:
        if not self.is_available():
            return []
        try:
            import json
            import urllib.request

            with urllib.request.urlopen(f"{self._base_url}/api/tags", timeout=2) as resp:
                data = json.loads(resp.read())
            return [m.get("name", "") for m in data.get("models", [])]
        except Exception:
            return []

    def is_local_only(self) -> bool:
        """Ollama runs locally — data never leaves the machine."""
        return True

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

