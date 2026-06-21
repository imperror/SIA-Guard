from __future__ import annotations

from typing import Any

import httpx

from sia_guard.ids import new_id


class McpError(RuntimeError):
    pass


async def mcp_request(
    base_url: str,
    method: str,
    params: dict[str, Any] | None = None,
    *,
    session_id: str | None = None,
    timeout: float = 10.0,
    extra_headers: dict[str, str] | None = None,
) -> dict[str, Any]:
    headers = dict(extra_headers or {})
    if session_id:
        headers["x-sia-session-id"] = session_id
    payload = {"jsonrpc": "2.0", "id": new_id("rpc"), "method": method, "params": params or {}}
    async with httpx.AsyncClient(timeout=timeout) as client:
        response = await client.post(base_url, json=payload, headers=headers)
        response.raise_for_status()
        data = response.json()
    if "error" in data:
        raise McpError(str(data["error"]))
    return data.get("result", {})
