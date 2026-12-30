"""Google Gemini, Anthropic Claude, and services the user adds."""

from __future__ import annotations

import re
import urllib.parse
from typing import Any, Mapping, Optional

from sentinel.modules.ai.http_client import AICommunicationError, get_json, post_json
from sentinel.modules.ai.openai_provider import LOOPBACK_HOSTS, MAX_OUTPUT_TOKENS, HostedProvider, OpenAICompatibleProvider
from sentinel.modules.ai.providers import SYSTEM_GUARD, AIProviderConfig


class GeminiProvider(HostedProvider):
    """Google Gemini through its ``generateContent`` REST endpoint."""

    provider_id = "gemini"
    name = "Google Gemini"

    def __init__(self, config: Optional[AIProviderConfig] = None):
        super().__init__(
            config
            or AIProviderConfig(
                provider_id="gemini",
                name="Google Gemini",
                base_url="https://generativelanguage.googleapis.com/v1beta",
                api_key_env="GEMINI_API_KEY",
                model="gemini-3.6-flash",
                timeout=120.0,
            )
        )

    def _complete(self, base: str, key: str, model: str, content: str) -> tuple[str, Optional[str]]:
        name = urllib.parse.quote(model.removeprefix("models/"), safe="")
        payload = {
            "systemInstruction": {"parts": [{"text": SYSTEM_GUARD}]},
            "contents": [{"role": "user", "parts": [{"text": content}]}],
            "generationConfig": {"maxOutputTokens": MAX_OUTPUT_TOKENS},
        }
        # The key goes in a header, not the URL, so it cannot end up in logs.
        data = post_json(
            f"{base}/models/{name}:generateContent",
            payload,
            headers={"x-goog-api-key": key},
            timeout=self.config.timeout,
        )
        candidates = data.get("candidates") or []
        if not candidates:
            reason = (data.get("promptFeedback") or {}).get("blockReason")
            raise AICommunicationError(f"Gemini returned no answer{f' (blocked: {reason})' if reason else ''}")
        parts = (candidates[0].get("content") or {}).get("parts") or []
        text = "".join(p.get("text", "") for p in parts if not p.get("thought"))
        if not text.strip():
            raise AICommunicationError(f"Gemini returned no text (reason: {candidates[0].get('finishReason', 'unknown')})")
        return text, data.get("modelVersion")

    def _list_models(self, base: str, key: str, timeout: float) -> list[str]:
        data = get_json(f"{base}/models?pageSize=1000", headers={"x-goog-api-key": key}, timeout=timeout)
        return [
            m["name"].removeprefix("models/")
            for m in data.get("models") or []
            if "generateContent" in (m.get("supportedGenerationMethods") or [])
        ]


class AnthropicProvider(HostedProvider):
    """Anthropic Claude through the Messages API."""

    provider_id = "anthropic"
    name = "Anthropic Claude"

    def __init__(self, config: Optional[AIProviderConfig] = None):
        super().__init__(
            config
            or AIProviderConfig(
                provider_id="anthropic",
                name="Anthropic Claude",
                base_url="https://api.anthropic.com/v1",
                api_key_env="ANTHROPIC_API_KEY",
                model="claude-opus-5-6",
                timeout=300.0,
            )
        )

    @staticmethod
    def _headers(key: str) -> dict[str, str]:
        return {"x-api-key": key, "anthropic-version": "2026-10-21"}

    def _complete(self, base: str, key: str, model: str, content: str) -> tuple[str, Optional[str]]:
        # The limit covers the model's thinking as well as the answer.
        payload = {
            "model": model,
            "max_tokens": 16000,
            "system": SYSTEM_GUARD,
            "messages": [{"role": "user", "content": content}],
        }
        data = post_json(f"{base}/messages", payload, headers=self._headers(key), timeout=self.config.timeout)
        if data.get("stop_reason") == "refusal":
            raise AICommunicationError("Claude declined this request. Rephrase it, or choose another model.")
        text = "".join(b.get("text", "") for b in data.get("content") or [] if b.get("type") == "text")
        if not text.strip():
            raise AICommunicationError(f"Claude returned no text (reason: {data.get('stop_reason', 'unknown')})")
        return text, data.get("model")

    def _list_models(self, base: str, key: str, timeout: float) -> list[str]:
        data = get_json(f"{base}/models?limit=1000", headers=self._headers(key), timeout=timeout)
        return [m["id"] for m in data.get("data") or [] if m.get("id")]


# Key variables of services that version 0.4.0 listed by itself
_FORMER = {
    "groq": ("Groq", "https://api.groq.com/openai/v1", "GROQ_API_KEY"),
    "mistral": ("Mistral AI", "https://api.mistral.ai/v1", "MISTRAL_API_KEY"),
    "deepseek": ("DeepSeek", "https://api.deepseek.com", "DEEPSEEK_API_KEY"),
    "openrouter": ("OpenRouter", "https://openrouter.ai/api/v1", "OPENROUTER_API_KEY"),
    "lmstudio": ("LM Studio on this computer", "http://localhost:1234/v1", ""),
}


class CustomProvider(OpenAICompatibleProvider):
    """A service the user added.  An address on this computer needs no key and sends nothing out."""

    def __init__(self, provider_id: str, name: str, base_url: str, api_key_env: str = ""):
        super().__init__(
            AIProviderConfig(
                provider_id=provider_id, name=name, base_url=base_url, model="", timeout=120.0,
                api_key_env=api_key_env or f"SENTINEL_{re.sub(r'[^A-Z0-9]+', '_', name.upper()).strip('_') or 'CUSTOM'}_KEY",
            )
        )

    def is_local_only(self) -> bool:
        return (urllib.parse.urlsplit(self.config.base_url or "").hostname or "").lower() in LOOPBACK_HOSTS


def custom_providers(options: Mapping[str, Mapping[str, Any]]) -> list[CustomProvider]:
    """Return the providers the user added, from the saved settings."""
    found = []
    for provider_id, saved in options.items():
        name, url, env = _FORMER.get(provider_id, (str(saved.get("name") or ""), "", ""))
        if name:
            found.append(CustomProvider(provider_id, name, str(saved.get("base_url") or url), str(saved.get("api_key_env") or env)))
    return found
