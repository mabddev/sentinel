"""AI provider interface and data models for SENTINEL.

Defines the abstract :class:`AIProvider` that all AI providers implement.
Providers are optional — missing providers do not prevent application
startup.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Optional, Union

from sentinel.core.logging import get_logger

log = get_logger(__name__)


@dataclass
class AIProviderConfig:
    """Configuration for an AI provider."""

    provider_id: str  # e.g. "openai-compatible", "ollama"
    name: str  # human-readable display name
    base_url: Optional[str] = None  # API endpoint
    api_key_env: Optional[str] = None  # env var name for API key (never stored)
    model: Optional[str] = None  # model name
    enabled: bool = False
    consent_required: bool = True  # always require consent for external sends
    local_only: bool = False  # if True, never send data externally
    timeout: float = 15.0  # network timeout in seconds
    max_prompt_chars: int = 60_000


@dataclass
class AIResponse:
    """Response from an AI provider."""

    text: str
    provider: str
    model: Optional[str]
    evidence_references: list[str] = field(default_factory=list)
    is_hypothesis: bool = False  # True if output is suggestive, not confirmed
    consent_obtained: bool = False
    redacted: bool = False
    redaction_summary: list[str] = field(default_factory=list)
    error: Optional[str] = None  # setup or transport error, if any


SYSTEM_GUARD = (
    "You are assisting a cybersecurity analyst reviewing locally imported evidence. "
    "Base your answer only on the prompt and the evidence provided with it. "
    "Never invent evidence, event IDs, IP addresses, or findings. "
    "Frame all conclusions as hypotheses for human verification, never as confirmed facts. "
    "Do not suggest commands that modify systems or exfiltrate data."
)


class AIProvider:
    """Abstract base class for AI providers.

    Subclasses implement:
    - ``is_available()`` — whether the provider can be used
    - ``get_models()`` — list of available models
    - ``generate(prompt, evidence_refs, consent)`` — generate a response
    """

    provider_id: str = "base"
    name: str = "Base AI Provider"
    config: Optional[AIProviderConfig] = None

    def __init__(self, config: Optional[AIProviderConfig] = None):
        self.config = config

    def is_available(self) -> bool:
        """Return True if the provider is configured and usable."""
        raise NotImplementedError

    def get_models(self) -> list[str]:
        """Return a list of available model names."""
        return []

    def fetch_models(self, timeout: float = 15.0) -> list[str]:
        """Ask the provider which models can be used."""
        return self.get_models()

    def generate(
        self,
        prompt: str,
        *,
        evidence_references: Optional[list[str]] = None,
        consent: bool = False,
        redact: Union[bool, Redactor] = True,
    ) -> AIResponse:
        """Generate an AI response.

        Parameters
        ----------
        prompt:
            The user's question or request.
        evidence_references:
            References to evidence being sent to the provider.  These are
            shown to the user before consent is obtained.
        consent:
            Whether the user has consented to sending data to this
            (potentially external) provider.
        redact:
            Whether to redact sensitive data before sending.

        Returns
        -------
        AIResponse
            The provider's response, with metadata about what was sent.
        """
        raise NotImplementedError

    def requires_consent(self) -> bool:
        """Return True if user consent is required before sending data."""
        if self.config is None:
            return True
        return self.config.consent_required

    def is_local_only(self) -> bool:
        """Return True if this provider never sends data externally."""
        if self.config is None:
            return False
        return self.config.local_only

