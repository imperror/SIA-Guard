from __future__ import annotations

from typing import Any

import httpx

from sia_guard.config import normalize_openai_base


async def chat_completion(
    base_url: str,
    *,
    model: str,
    messages: list[dict[str, Any]],
    tools: list[dict[str, Any]] | None = None,
    session_id: str | None = None,
    temperature: float | None = None,
    max_tokens: int | None = None,
    timeout: float = 30.0,
    extra_headers: dict[str, str] | None = None,
) -> dict[str, Any]:
    headers = dict(extra_headers or {})
    if session_id:
        headers["x-sia-session-id"] = session_id
    payload: dict[str, Any] = {"model": model, "messages": messages}
    if temperature is not None:
        payload["temperature"] = temperature
    if max_tokens is not None:
        payload["max_tokens"] = max_tokens
    if tools is not None:
        payload["tools"] = tools
        payload["tool_choice"] = "auto"
    async with httpx.AsyncClient(timeout=timeout) as client:
        response = await client.post(f"{normalize_openai_base(base_url)}/chat/completions", json=payload, headers=headers)
        response.raise_for_status()
        return response.json()
