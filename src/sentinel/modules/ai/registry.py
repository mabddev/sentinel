"""AI provider registry for SENTINEL.

Manages available AI providers.  Missing providers do not prevent
application startup.
"""

from __future__ import annotations

from typing import Optional

from sentinel.core.logging import get_logger
from sentinel.modules.ai.providers import AIProvider

log = get_logger(__name__)


class AIProviderRegistry:
    """Registry of AI providers."""

    def __init__(self):
        self._providers: dict[str, AIProvider] = {}
        self._active: Optional[AIProvider] = None

    def register(self, provider: AIProvider) -> None:
        """Register an AI provider."""
        self._providers[provider.provider_id] = provider
        log.debug("Registered AI provider %r", provider.provider_id)  # no availability check: it uses the network

    def remove(self, provider_id: str) -> None:
        """Forget a provider the user added."""
        self._providers.pop(provider_id, None)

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

    def configure_provider(
        self,
        provider_id: str,
        *,
        base_url: Optional[str] = None,
        model: Optional[str] = None,
        api_key_env: Optional[str] = None,
    ) -> bool:
        """Update a registered provider's in-memory configuration.

        Only the endpoint, model, and variable name may be saved.  API keys
        are read at request time and never stored.
        """
        provider = self._providers.get(provider_id)
        if provider is None or provider.config is None:
            return False
        if base_url is not None:
            provider.config.base_url = base_url.strip() or None
            ollama_base = getattr(provider, "_base_url", None)
            if ollama_base is not None:
                provider._base_url = provider.config.base_url or "http://localhost:11434"
        if model is not None:
            provider.config.model = model.strip() or None
        if api_key_env is not None and provider.config.api_key_env is not None:
            provider.config.api_key_env = api_key_env.strip() or provider.config.api_key_env
        return True


def build_default_registry() -> AIProviderRegistry:
    """Return an AI provider registry with built-in providers registered.

    Providers are registered but not activated by default.  AI is optional
    and must never be required for core functionality.
    """
    registry = AIProviderRegistry()
    from sentinel.modules.ai.hosted_providers import AnthropicProvider, GeminiProvider
    from sentinel.modules.ai.openai_provider import OpenAICompatibleProvider
    from sentinel.modules.ai.ollama_provider import OllamaProvider

    registry.register(OpenAICompatibleProvider())
    registry.register(GeminiProvider())
    registry.register(AnthropicProvider())
    registry.register(OllamaProvider())
    return registry

