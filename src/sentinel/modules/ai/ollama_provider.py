"""Local Ollama AI provider for SENTINEL.

Optional provider that talks to a locally running Ollama instance.  Data
never leaves the local machine: non-loopback endpoints are refused unless
the user explicitly disables the ``local_only`` guard.  Consent is still
obtained before sending prompt text.
"""

from __future__ import annotations

import json
import urllib.parse
import urllib.request
from typing import Optional, Union

from sentinel.core.logging import get_logger
from sentinel.modules.ai.http_client import AICommunicationError, post_json
from sentinel.modules.ai.openai_provider import HYPOTHESIS_PREFIX
from sentinel.modules.ai.providers import SYSTEM_GUARD, AIProvider, AIProviderConfig, AIResponse
from sentinel.modules.ai.redaction import Redactor, redact_sensitive_text

log = get_logger(__name__)

_LOOPBACK_HOSTS = {"localhost", "127.0.0.1", "::1", "[::1]"}


def _is_loopback_url(url: str) -> bool:
    host = urllib.parse.urlparse(url).hostname or ""
    return host.lower() in _LOOPBACK_HOSTS


class OllamaProvider(AIProvider):
    """AI provider backed by a local Ollama instance."""

    provider_id = "ollama"
    name = "Ollama (Local)"

    def __init__(self, config: Optional[AIProviderConfig] = None):
        super().__init__(
            config
            or AIProviderConfig(
                provider_id="ollama",
                name="Ollama (Local)",
                base_url="http://localhost:11434",
                model="",
                consent_required=True,
                local_only=True,
                timeout=300.0,  # local models can be slow
            )
        )
        self._base_url = (self.config.base_url if self.config else None) or "http://localhost:11434"

    def is_local_only(self) -> bool:
        """Ollama with a loopback endpoint never sends data off-machine."""
        if self.config and not self.config.local_only:
            return False
        return _is_loopback_url(self._base_url)

    def is_available(self) -> bool:
        """Check if Ollama is reachable (best-effort, short timeout)."""
        try:
            with urllib.request.urlopen(f"{self._base_url}/api/tags", timeout=2) as resp:
                return resp.status == 200
        except Exception:
            return False

    def get_models(self) -> list[str]:
        if not self.is_available():
            return []
        try:
            with urllib.request.urlopen(f"{self._base_url}/api/tags", timeout=2) as resp:
                data = json.loads(resp.read())
            return [m.get("name", "") for m in data.get("models", []) if m.get("name")]
        except Exception:
            return []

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
        if not consent and self.requires_consent():
            return AIResponse(
                text="",
                provider=self.provider_id,
                model=model,
                evidence_references=refs,
                consent_obtained=False,
                redacted=bool(redact),
            )

        if self.config and self.config.local_only and not _is_loopback_url(self._base_url):
            return AIResponse(
                text="",
                provider=self.provider_id,
                model=model,
                evidence_references=refs,
                consent_obtained=False,
                redacted=bool(redact),
                error=(
                    "Local-only guard: Ollama endpoint must be on localhost/127.0.0.1. "
                    "Change the endpoint only if you explicitly allow external transmission."
                ),
            )

        prompt_result = redact_sensitive_text(prompt, redact=redact)
        refs_result = redact_sensitive_text(", ".join(refs), redact=redact)
        summary = sorted(set(prompt_result.summary + refs_result.summary))
        safe_refs = [r.strip() for r in refs_result.text.split(",") if r.strip()] if refs else []

        chosen_model = model or (self.get_models()[:1] or [""])[0]
        if not chosen_model:
            return AIResponse(
                text="",
                provider=self.provider_id,
                model=None,
                evidence_references=refs,
                consent_obtained=False,
                redacted=bool(redact),
                redaction_summary=summary,
                error="No local Ollama model found. Pull a model (e.g. 'ollama pull llama3.2') or set a model name.",
            )

        user_content = f"Prompt: {prompt_result.text[: self.config.max_prompt_chars if self.config else 8000]}"
        if safe_refs:
            user_content += "\nExplicitly supplied evidence references: " + ", ".join(safe_refs)

        payload = {
            "model": chosen_model,
            "messages": [
                {"role": "system", "content": SYSTEM_GUARD},
                {"role": "user", "content": user_content},
            ],
            "stream": False,
            "options": {"num_ctx": 8192},  # the default is too short for evidence
        }
        try:
            data = post_json(
                f"{self._base_url}/api/chat",
                payload,
                timeout=self.config.timeout if self.config else 15.0,
            )
            content = (data.get("message") or {}).get("content", "")
            if not isinstance(content, str):
                raise AICommunicationError("Ollama returned non-text content")
            return AIResponse(
                text=HYPOTHESIS_PREFIX + content.strip(),
                provider=self.provider_id,
                model=data.get("model") or chosen_model,
                evidence_references=refs,
                is_hypothesis=True,
                consent_obtained=True,
                redacted=bool(redact),
                redaction_summary=summary,
            )
        except AICommunicationError as exc:
            log.warning("Ollama request failed: %s", exc)
            return AIResponse(
                text="",
                provider=self.provider_id,
                model=chosen_model,
                evidence_references=refs,
                consent_obtained=False,
                redacted=bool(redact),
                redaction_summary=summary,
                error=str(exc),
            )
