"""Minimal OpenAI-compatible client for OmniRouter."""
from typing import Optional, List, Dict
import aiohttp
import config


class OmniRouter:
    def __init__(self, base_url: str = None, api_key: str = None):
        self.base_url = (base_url or config.OMNIROUTER_BASE_URL).rstrip("/")
        self.api_key = api_key or config.OMNIROUTER_API_KEY
        self._session: Optional[aiohttp.ClientSession] = None

    async def _session_get(self) -> aiohttp.ClientSession:
        if self._session is None or self._session.closed:
            self._session = aiohttp.ClientSession(
                headers={
                    "Authorization": f"Bearer {self.api_key}",
                    "Content-Type": "application/json",
                },
                timeout=aiohttp.ClientTimeout(total=300),
            )
        return self._session

    async def close(self):
        if self._session and not self._session.closed:
            await self._session.close()

    async def list_models(self) -> List[str]:
        if not self.api_key:
            raise RuntimeError("OMNIROUTER_API_KEY not set")
        session = await self._session_get()
        async with session.get(f"{self.base_url}/models") as r:
            r.raise_for_status()
            data = await r.json()
            return [m.get("id") for m in data.get("data", []) if m.get("id")]

    async def chat_raw(self, messages, model=None, tools=None, temperature=0.3):
        """Poora message dict wapas (tool_calls ke liye). Model support na
        kare to exception aayega, caller JSON mode par chala jayega."""
        if not self.api_key:
            raise RuntimeError("OMNIROUTER_API_KEY not set")
        session = await self._session_get()
        payload = {"model": model or config.OMNIROUTER_DEFAULT_MODEL,
                   "messages": messages, "temperature": temperature}
        if tools:
            payload["tools"] = tools
            payload["tool_choice"] = "auto"
        async with session.post(f"{self.base_url}/chat/completions", json=payload) as r:
            if r.status != 200:
                raise RuntimeError(f"OmniRouter {r.status}: {(await r.text())[:400]}")
            data = await r.json()
        return data["choices"][0]["message"] or {}

    async def chat(
        self,
        messages: List[Dict[str, str]],
        model: Optional[str] = None,
        temperature: float = 0.3,
        max_tokens: Optional[int] = None,
    ) -> str:
        if not self.api_key:
            raise RuntimeError("OMNIROUTER_API_KEY not set")
        session = await self._session_get()
        payload = {
            "model": model or config.OMNIROUTER_DEFAULT_MODEL,
            "messages": messages,
            "temperature": temperature,
        }
        if max_tokens:
            payload["max_tokens"] = max_tokens
        async with session.post(f"{self.base_url}/chat/completions", json=payload) as r:
            if r.status != 200:
                text = await r.text()
                raise RuntimeError(f"OmniRouter {r.status}: {text[:400]}")
            data = await r.json()
        try:
            msg = data["choices"][0]["message"] or {}
            content = msg.get("content") or msg.get("reasoning_content") or msg.get("reasoning")
            if content:
                return content
            raise RuntimeError("Empty OmniRouter reply: " + str(data)[:400])
        except (KeyError, IndexError, TypeError, AttributeError):
            raise RuntimeError(f"Unexpected OmniRouter response: {str(data)[:400]}")
