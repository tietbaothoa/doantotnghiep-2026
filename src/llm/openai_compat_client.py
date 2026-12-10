"""Generic OpenAI-compatible chat client (e.g. a DeepSeek endpoint).

Env vars:
    OPENAI_COMPAT_BASE_URL  - endpoint base URL
    OPENAI_COMPAT_API_KEY   - API key
    OPENAI_COMPAT_MODEL     - model id, e.g. deepseek-v4-flash
"""
from __future__ import annotations

import os

from src.llm.nvidia_client import NvidiaLLMClient


class OpenAICompatLLMClient(NvidiaLLMClient):
    """Same request/response contract as the NVIDIA NIM client, other endpoint."""

    LOG_LABEL = "OpenAI-compatible endpoint"

    def __init__(self, temperature: float = 0.1, max_tokens: int = 2048) -> None:
        from openai import OpenAI

        base_url = os.environ.get("OPENAI_COMPAT_BASE_URL")
        api_key = os.environ.get("OPENAI_COMPAT_API_KEY")
        if not base_url or not api_key:
            raise ValueError("OPENAI_COMPAT_BASE_URL and OPENAI_COMPAT_API_KEY must be set")
        self._client = OpenAI(base_url=base_url, api_key=api_key, timeout=120, max_retries=3)
        self._model = os.environ.get("OPENAI_COMPAT_MODEL", "deepseek-v4-flash")
        self._temperature = temperature
        self._max_tokens = max_tokens
        print(f"[OpenAICompatLLM] Using model: {self._model}")

    def analyze(self, event_summary, context_summary, matched_rules=None) -> dict:
        result = super().analyze(event_summary, context_summary, matched_rules)
        result["provider"] = "openai_compat"
        return result

    def fallback(self) -> dict:
        result = super().fallback()
        result["provider"] = "openai_compat"
        return result
