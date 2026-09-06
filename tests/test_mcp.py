"""Testes do servidor MCP."""

import unittest

from src.gate import AuthorizationGate
from src.mcp import McpServer
from src.tools.registry import Tool, ToolRegistry


def _registry() -> ToolRegistry:
    gate = AuthorizationGate()
    gate.declare_objective("teste")
    gate.confirm_objective()
    reg = ToolRegistry(gate)
    reg.register(Tool(name="probe", description="sonda o alvo", parameters={"type": "object", "properties": {}},
                      target_arg=None, func=lambda a: "probe:ok"))
    return reg


class TestMcp(unittest.TestCase):
    def test_initialize(self):
        r = McpServer(_registry()).handle({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
        self.assertEqual(r["result"]["serverInfo"]["name"], "ultron")
        self.assertIn("tools", r["result"]["capabilities"])

    def test_tools_list(self):
        r = McpServer(_registry()).handle({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
        names = [t["name"] for t in r["result"]["tools"]]
        self.assertIn("probe", names)

    def test_tools_call(self):
        r = McpServer(_registry()).handle({
            "jsonrpc": "2.0", "id": 3, "method": "tools/call",
            "params": {"name": "probe", "arguments": {}},
        })
        self.assertEqual(r["result"]["content"][0]["text"], "probe:ok")

    def test_unknown_method(self):
        r = McpServer(_registry()).handle({"jsonrpc": "2.0", "id": 4, "method": "nope"})
        self.assertEqual(r["error"]["code"], -32601)


if __name__ == "__main__":
    unittest.main()
