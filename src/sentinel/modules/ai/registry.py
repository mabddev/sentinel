"""AI provider registry for SENTINEL.

Manages available AI providers.  Missing providers do not prevent
application startup.
"""

from __future__ import annotations

from typing import Optional

from sentinel.core.logging import get_logger
from sentinel.modules.ai.providers import AIProvider, AIProviderConfig

log = get_logger(__name__)


class AIProviderRegistry:
    """Registry of AI providers."""

    def __init__(self):
        self._providers: dict[str, AIProvider] = {}
        self._active: Optional[AIProvider] = None

    def register(self, provider: AIProvider) -> None:
        """Register an AI provider."""
        self._providers[provider.provider_id] = provider
        log.debug("Registered AI provider %r (available=%s)", provider.provider_id, provider.is_available())

    def get_provider(self, provider_id: str) -> Optional[AIProvider]:
        return self._providers.get(provider_id)

    def list_providers(self) -> list[AIProvider]:
        return list(self._providers.values())

    def available_providers(self) -> list[AIProvider]:
        return [p for p in self._providers.values() if p.is_available()]

    def set_active(self, provider_id: str) -> bool:
        """Set the active AI provider."""
        provider = self._providers.get(provider_id)
        if provider is None:
            return False
        self._active = provider
        return True

    @property
    def active(self) -> Optional[AIProvider]:
        return self._active


def build_default_registry() -> AIProviderRegistry:
    """Return an AI provider registry with built-in providers registered.

    Providers are registered but not activated by default.  AI is optional
    and must never be required for core functionality.
    """
    registry = AIProviderRegistry()
    from sentinel.modules.ai.openai_provider import OpenAICompatibleProvider
    from sentinel.modules.ai.ollama_provider import OllamaProvider

    registry.register(OpenAICompatibleProvider())
    registry.register(OllamaProvider())
    return registry

