"""AI integration package for SENTINEL.

AI is optional and must never be required for core application
functionality.  Defines a provider interface so different providers can
be added without changing analysis modules.

Per project specification section 13:
- AI may explain findings, summarize investigations, suggest questions,
  explain configuration options, draft reports, identify possible
  relationships (for human verification)
- AI must not invent evidence, silently upload files/secrets, automatically
  apply config changes, execute commands, or present hypotheses as confirmed
- Show which evidence was supplied; require consent before sending data
  externally; offer redaction and local-only modes

Providers: OpenAI and compatible services, Google Gemini, Anthropic Claude,
local models through Ollama, and any OpenAI-compatible service the user adds.
"""

from sentinel.modules.ai.providers import AIProvider, AIProviderConfig, AIResponse
from sentinel.modules.ai.registry import AIProviderRegistry, build_default_registry

__all__ = [
    "AIProvider",
    "AIProviderConfig",
    "AIResponse",
    "AIProviderRegistry",
    "build_default_registry",
]
