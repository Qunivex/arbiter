"""FastAPI app speaking the MCP JSON-RPC protocol.

Only the methods Arbiter's proxy cares about are implemented:
  - initialize
  - tools/list
  - tools/call
  - ping
"""
from __future__ import annotations

import json
import logging
from typing import Any

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

from .tools import TOOLS, call_tool

log = logging.getLogger("devops_mcp")
logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")

app = FastAPI(title="Mock DevOps MCP server", version="0.1.0")


def _rpc_ok(rpc_id: Any, result: Any) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": rpc_id, "result": result}


def _rpc_err(rpc_id: Any, code: int, message: str, data: Any = None) -> dict[str, Any]:
    e: dict[str, Any] = {"code": code, "message": message}
    if data is not None:
        e["data"] = data
    return {"jsonrpc": "2.0", "id": rpc_id, "error": e}


@app.get("/healthz")
async def healthz() -> dict[str, str]:
    return {"status": "ok"}


@app.post("/mcp")
async def mcp(request: Request) -> JSONResponse:
    try:
        body = await request.json()
    except json.JSONDecodeError:
        return JSONResponse(_rpc_err(None, -32700, "parse error"))

    rpc_id = body.get("id")
    method = body.get("method")
    params = body.get("params") or {}

    if method == "initialize":
        return JSONResponse(
            _rpc_ok(
                rpc_id,
                {
                    "protocolVersion": "2024-11-05",
                    "serverInfo": {"name": "devops-mcp", "version": "0.1.0"},
                    "capabilities": {"tools": {}},
                },
            )
        )

    if method == "ping":
        return JSONResponse(_rpc_ok(rpc_id, {}))

    if method == "tools/list":
        tools = [
            {
                "name": name,
                "description": meta["description"],
                "inputSchema": meta["inputSchema"],
            }
            for name, meta in TOOLS.items()
        ]
        return JSONResponse(_rpc_ok(rpc_id, {"tools": tools}))

    if method == "tools/call":
        tool_name = params.get("name")
        arguments = params.get("arguments") or {}
        if not tool_name:
            return JSONResponse(_rpc_err(rpc_id, -32602, "missing tool name"))
        try:
            result = call_tool(tool_name, arguments)
        except KeyError as exc:
            return JSONResponse(_rpc_err(rpc_id, -32601, str(exc)))
        except Exception as exc:  # noqa: BLE001
            log.exception("tool failed: %s", tool_name)
            return JSONResponse(_rpc_err(rpc_id, -32603, f"tool error: {exc}"))
        # MCP content protocol — wrap in a text content item
        return JSONResponse(
            _rpc_ok(
                rpc_id,
                {
                    "content": [{"type": "text", "text": json.dumps(result)}],
                    "isError": False,
                    "_meta": {"tool": tool_name},
                },
            )
        )

    return JSONResponse(_rpc_err(rpc_id, -32601, f"method not found: {method}"))
