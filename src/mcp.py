"""Servidor MCP (Model Context Protocol) — expõe as tools do registry via JSON-RPC 2.0.

Permite que clientes MCP (Claude Desktop, Cursor, etc.) usem o arsenal do Ultron
como ferramentas padrão. O dispatch() continua impondo o gate de autorização.
"""

from __future__ import annotations

import json
import sys
from typing import Any

from src.tools.registry import ToolRegistry

PROTOCOL_VERSION = "2024-11-05"


class McpServer:
    def __init__(self, registry: ToolRegistry, name: str = "ultron", version: str = "1.0.0"):
        self.registry = registry
        self.name = name
        self.version = version

    def handle(self, message: dict[str, Any]) -> dict[str, Any]:
        method = message.get("method", "")
        mid = message.get("id")
        params = message.get("params") or {}
        if method == "initialize":
            return self._ok(mid, {
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": {"tools": {}},
                "serverInfo": {"name": self.name, "version": self.version},
            })
        if method == "notifications/initialized":
            return {"jsonrpc": "2.0"}  # notificação, sem id
        if method == "ping":
            return self._ok(mid, {})
        if method == "tools/list":
            return self._ok(mid, {"tools": self._list_tools()})
        if method == "tools/call":
            return self._call_tool(mid, params)
        return self._err(mid, -32601, f"Method not found: {method}")

    def _list_tools(self) -> list[dict[str, Any]]:
        out = []
        for t in self.registry._tools.values():
            out.append({
                "name": t.name,
                "description": t.description or "",
                "inputSchema": t.parameters or {"type": "object", "properties": {}},
            })
        return out

    def _call_tool(self, mid: Any, params: dict[str, Any]) -> dict[str, Any]:
        name = params.get("name", "")
        args = params.get("arguments") or {}
        try:
            result = self.registry.dispatch(name, args)
        except Exception as e:  # noqa: BLE001 — GateError/ToolNotFound/vazio viram erro MCP
            return self._err(mid, -32000, str(e))
        return self._ok(mid, {"content": [{"type": "text", "text": str(result)}], "isError": False})

    def run_stdio(self) -> None:
        """Loop JSON-RPC sobre stdio (cada mensagem é uma linha JSON)."""
        for line in sys.stdin:
            line = line.strip()
            if not line:
                continue
            try:
                msg = json.loads(line)
            except json.JSONDecodeError:
                continue
            sys.stdout.write(json.dumps(self.handle(msg)) + "\n")
            sys.stdout.flush()

    @staticmethod
    def _ok(mid: Any, result: dict[str, Any]) -> dict[str, Any]:
        return {"jsonrpc": "2.0", "id": mid, "result": result}

    @staticmethod
    def _err(mid: Any, code: int, message: str) -> dict[str, Any]:
        return {"jsonrpc": "2.0", "id": mid, "error": {"code": code, "message": message}}
