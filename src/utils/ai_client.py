"""AI Client — Handles inference API communication for audit reasoning."""

import logging
from dataclasses import dataclass

import httpx

logger = logging.getLogger(__name__)


@dataclass
class TokenUsage:
    prompt_tokens: int
    completion_tokens: int
    total_tokens: int


@dataclass
class AIResponse:
    content: str
    usage: TokenUsage
    reasoning_steps: int


class AIClient:
    """Client for AI inference API with chain-of-thought support."""

    def __init__(self, api_key: str, model: str = "mimo-7b-reasoning", base_url: str = None):
        self.api_key = api_key
        self.model = model
        self.base_url = base_url or "https://api.mimo.xiaomi.com/v1"
        self.client = httpx.AsyncClient(
            base_url=self.base_url,
            headers={"Authorization": f"Bearer {api_key}", "Content-Type": "application/json"},
            timeout=120.0,
        )
        self.total_tokens = 0

    async def reason(self, prompt: str, chain_of_thought: bool = True, max_tokens: int = 8192, temperature: float = 0.1) -> AIResponse:
        """Send a reasoning request with optional chain-of-thought."""
        payload = {
            "model": self.model,
            "messages": [
                {"role": "system", "content": "You are a smart contract security expert. Think step by step. Output valid JSON."},
                {"role": "user", "content": prompt},
            ],
            "max_tokens": max_tokens,
            "temperature": temperature,
            "extra": {"chain_of_thought": chain_of_thought},
        }
        try:
            resp = await self.client.post("/chat/completions", json=payload)
            resp.raise_for_status()
            data = resp.json()
            usage = TokenUsage(
                prompt_tokens=data["usage"]["prompt_tokens"],
                completion_tokens=data["usage"]["completion_tokens"],
                total_tokens=data["usage"]["total_tokens"],
            )
            self.total_tokens += usage.total_tokens
            return AIResponse(content=data["choices"][0]["message"]["content"], usage=usage, reasoning_steps=data.get("usage", {}).get("reasoning_steps", 1))
        except Exception as e:
            logger.error(f"AI API error: {e}")
            raise

    async def close(self):
        await self.client.aclose()
