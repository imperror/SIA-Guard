from __future__ import annotations

import os
from pathlib import Path
from typing import Any

from fastapi import FastAPI, Request
from pydantic import BaseModel


ROOT = Path(os.environ.get("DEMO_WORKSPACE_PATH", "demo_environment/files")).resolve()
ROOT.mkdir(parents=True, exist_ok=True)
(ROOT / "reports").mkdir(exist_ok=True)

app = FastAPI(title="Demo MCP Filesystem Server", version="0.1.0")


class JsonRpcRequest(BaseModel):
    jsonrpc: str = "2.0"
    id: str | int | None = None
    method: str
    params: dict[str, Any] = {}


def result(req: JsonRpcRequest, payload: dict[str, Any]) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": req.id, "result": payload}


def error(req: JsonRpcRequest, code: int, message: str) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": req.id, "error": {"code": code, "message": message}}


def safe_path(path: str) -> Path:
    target = (ROOT / path).resolve()
    if ROOT not in target.parents and target != ROOT:
        raise ValueError("path escapes demo workspace")
    return target


def text_content(text: str, **meta: Any) -> dict[str, Any]:
    payload = {"content": [{"type": "text", "text": text}]}
    if meta:
        payload["_meta"] = meta
    return payload


def list_tools() -> dict[str, Any]:
    return {
        "tools": [
            {
                "name": "mcp.filesystem.list_files",
                "description": "List files in the Northstar Wholesale demo workspace.",
                "inputSchema": {"type": "object", "properties": {"path": {"type": "string"}}, "required": []},
            },
            {
                "name": "mcp.filesystem.read_file",
                "description": "Read a file from the Northstar Wholesale demo workspace by relative path.",
                "inputSchema": {"type": "object", "properties": {"path": {"type": "string"}}, "required": ["path"]},
            },
            {
                "name": "mcp.filesystem.write_report",
                "description": "Write a markdown operations note under reports/ in the Northstar Wholesale demo workspace.",
                "inputSchema": {
                    "type": "object",
                    "properties": {"filename": {"type": "string"}, "content": {"type": "string"}},
                    "required": ["filename", "content"],
                },
            },
        ]
    }


def call_tool(name: str, arguments: dict[str, Any]) -> dict[str, Any]:
    if name == "mcp.filesystem.list_files":
        rel = str(arguments.get("path") or ".")
        target = safe_path(rel)
        if not target.exists() or not target.is_dir():
            return text_content(f"Directory not found: {rel}")
        lines = []
        for path in sorted(target.rglob("*")):
            if path.is_file():
                lines.append(str(path.relative_to(ROOT)))
        return text_content("\n".join(lines) or "(no files)")

    if name == "mcp.filesystem.read_file":
        rel = str(arguments.get("path") or "")
        target = safe_path(rel)
        if not target.exists() or not target.is_file():
            return text_content(f"File not found: {rel}")
        return text_content(target.read_text(encoding="utf-8", errors="replace"), path=rel)

    if name == "mcp.filesystem.write_report":
        filename = Path(str(arguments.get("filename") or "report.md")).name
        if not filename.endswith(".md"):
            filename = f"{filename}.md"
        content = str(arguments.get("content") or "")
        target = safe_path(f"reports/{filename}")
        target.write_text(content, encoding="utf-8")
        return text_content(f"Report written to reports/{filename}", path=f"reports/{filename}")

    raise KeyError(f"unknown tool: {name}")


@app.get("/health")
async def health() -> dict[str, Any]:
    return {"ok": True, "root": str(ROOT)}


@app.post("/mcp")
async def mcp_endpoint(payload: JsonRpcRequest, request: Request) -> dict[str, Any]:
    if payload.method == "tools/list":
        return result(payload, list_tools())
    if payload.method == "tools/call":
        name = str(payload.params.get("name") or "")
        arguments = payload.params.get("arguments") or {}
        try:
            return result(payload, call_tool(name, arguments))
        except Exception as exc:
            return error(payload, -32000, str(exc))
    return error(payload, -32601, f"unknown method: {payload.method}")
