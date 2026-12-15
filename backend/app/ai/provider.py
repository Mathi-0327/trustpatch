"""LLM provider abstraction with None, Gemini, Anthropic, and OpenAI adapters."""

import asyncio
import json
import random
import time
from abc import ABC, abstractmethod
from typing import Any

import httpx

from app.config import Settings, get_settings


class LLMUnavailableError(Exception):
    """Raised when LLM is disabled, unconfigured, failing, or circuit-broken."""


class LLMProvider(ABC):
    """Provider interface for JSON-only advisory calls."""

    name: str

    @abstractmethod
    async def complete_json(
        self,
        system: str,
        user: str,
        schema: dict[str, Any],
        max_tokens: int = 900,
    ) -> dict[str, Any]:
        """Request structured JSON output from the model."""


class NoneProvider(LLMProvider):
    """Offline default provider that triggers deterministic templates."""

    name = "none"

    async def complete_json(
        self,
        system: str,
        user: str,
        schema: dict[str, Any],
        max_tokens: int = 900,
    ) -> dict[str, Any]:
        _ = (system, user, schema, max_tokens)
        raise LLMUnavailableError("LLM provider is set to none")


class _CircuitBreaker:
    """Trips for 60 s after 3 consecutive provider failures."""

    def __init__(self, threshold: int = 3, cooldown_s: float = 60.0) -> None:
        self.threshold = threshold
        self.cooldown_s = cooldown_s
        self.failures = 0
        self.open_until = 0.0

    def ensure_closed(self) -> None:
        if time.monotonic() < self.open_until:
            raise LLMUnavailableError("LLM circuit breaker open")

    def record_success(self) -> None:
        self.failures = 0
        self.open_until = 0.0

    def record_failure(self) -> None:
        self.failures += 1
        if self.failures >= self.threshold:
            self.open_until = time.monotonic() + self.cooldown_s


_CIRCUIT = _CircuitBreaker()


def _extract_json_object(raw_text: str) -> dict[str, Any]:
    cleaned = raw_text.strip()
    if cleaned.startswith("```"):
        lines = cleaned.splitlines()
        if lines and lines[0].startswith("```"):
            lines = lines[1:]
        if lines and lines[-1].strip().startswith("```"):
            lines = lines[:-1]
        cleaned = "\n".join(lines).strip()
    parsed = json.loads(cleaned)
    if not isinstance(parsed, dict):
        raise ValueError("LLM output must be a JSON object")
    return parsed


class _HttpJsonProvider(LLMProvider):
    """Shared HTTP retry, timeout, and circuit-breaker execution for fixed endpoints."""

    def __init__(self, settings: Settings) -> None:
        self.settings = settings
        if not settings.llm_api_key.strip():
            raise LLMUnavailableError("LLM_API_KEY is not configured")

    async def _post_with_retry(
        self,
        url: str,
        headers: dict[str, str],
        payload: dict[str, Any],
    ) -> dict[str, Any]:
        _CIRCUIT.ensure_closed()
        timeout = float(self.settings.llm_timeout_seconds)
        async with httpx.AsyncClient(timeout=timeout) as client:
            for attempt in range(2):
                try:
                    resp = await client.post(url, headers=headers, json=payload)
                    if resp.status_code in {429, 500, 502, 503, 504} and attempt == 0:
                        await asyncio.sleep(0.3 + random.uniform(0.0, 0.3))  # noqa: S311  # nosec B311
                        continue
                    resp.raise_for_status()
                    data = resp.json()
                    if not isinstance(data, dict):
                        raise ValueError("Unexpected non-object HTTP response")
                    _CIRCUIT.record_success()
                    return data
                except (httpx.HTTPError, ValueError) as exc:
                    if attempt == 1:
                        _CIRCUIT.record_failure()
                        raise LLMUnavailableError(f"LLM call failed: {type(exc).__name__}") from exc
        _CIRCUIT.record_failure()
        raise LLMUnavailableError("LLM call exhausted retries")


class OpenAIProvider(_HttpJsonProvider):
    """OpenAI Chat Completions JSON adapter (fixed endpoint)."""

    name = "openai"
    _ENDPOINT = "https://api.openai.com/v1/chat/completions"

    async def complete_json(
        self,
        system: str,
        user: str,
        schema: dict[str, Any],
        max_tokens: int = 900,
    ) -> dict[str, Any]:
        _ = schema
        model = self.settings.llm_model or "gpt-4o-mini"
        headers = {
            "Authorization": f"Bearer {self.settings.llm_api_key}",
            "Content-Type": "application/json",
        }
        payload = {
            "model": model,
            "temperature": 0.1,
            "max_tokens": max_tokens,
            "response_format": {"type": "json_object"},
            "messages": [
                {"role": "system", "content": system},
                {"role": "user", "content": user},
            ],
        }
        data = await self._post_with_retry(self._ENDPOINT, headers, payload)
        choices = data.get("choices") or []
        content = choices[0]["message"]["content"]
        return _extract_json_object(str(content))


class AnthropicProvider(_HttpJsonProvider):
    """Anthropic Messages API JSON adapter (fixed endpoint)."""

    name = "anthropic"
    _ENDPOINT = "https://api.anthropic.com/v1/messages"

    async def complete_json(
        self,
        system: str,
        user: str,
        schema: dict[str, Any],
        max_tokens: int = 900,
    ) -> dict[str, Any]:
        _ = schema
        model = self.settings.llm_model or "claude-3-5-haiku-latest"
        headers = {
            "x-api-key": self.settings.llm_api_key,
            "anthropic-version": "2023-06-01",
            "Content-Type": "application/json",
        }
        payload = {
            "model": model,
            "temperature": 0.1,
            "max_tokens": max_tokens,
            "system": system,
            "messages": [{"role": "user", "content": user}],
        }
        data = await self._post_with_retry(self._ENDPOINT, headers, payload)
        blocks = data.get("content") or []
        text = "".join(str(b.get("text", "")) for b in blocks if isinstance(b, dict))
        return _extract_json_object(text)


class GeminiProvider(_HttpJsonProvider):
    """Google Gemini generateContent JSON adapter (fixed endpoint)."""

    name = "gemini"
    _BASE = "https://generativelanguage.googleapis.com/v1beta/models"

    async def complete_json(
        self,
        system: str,
        user: str,
        schema: dict[str, Any],
        max_tokens: int = 900,
    ) -> dict[str, Any]:
        _ = schema
        model = self.settings.llm_model or "gemini-2.0-flash"
        url = f"{self._BASE}/{model}:generateContent"
        headers = {
            "x-goog-api-key": self.settings.llm_api_key,
            "Content-Type": "application/json",
        }
        payload = {
            "systemInstruction": {"parts": [{"text": system}]},
            "contents": [{"role": "user", "parts": [{"text": user}]}],
            "generationConfig": {
                "temperature": 0.1,
                "maxOutputTokens": max_tokens,
                "responseMimeType": "application/json",
            },
        }
        data = await self._post_with_retry(url, headers, payload)
        candidates = data.get("candidates") or []
        parts = candidates[0]["content"]["parts"]
        text = "".join(str(p.get("text", "")) for p in parts if isinstance(p, dict))
        return _extract_json_object(text)


def get_llm_provider(settings: Settings | None = None) -> LLMProvider:
    """Factory returning the configured LLMProvider (falls back to NoneProvider)."""
    cfg = settings or get_settings()
    if cfg.llm_provider == "none" or not cfg.llm_api_key.strip():
        return NoneProvider()
    if cfg.llm_provider == "openai":
        return OpenAIProvider(cfg)
    if cfg.llm_provider == "anthropic":
        return AnthropicProvider(cfg)
    if cfg.llm_provider == "gemini":
        return GeminiProvider(cfg)
    return NoneProvider()
