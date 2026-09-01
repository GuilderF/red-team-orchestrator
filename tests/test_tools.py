"""Testes do ToolRegistry: schema, dispatch e a barreira do gate."""

import unittest

from src.gate import AuthorizationGate, GateError, GateState
from src.tools.registry import Tool, ToolNotFoundError, ToolRegistry


def _running_gate():
    gate = AuthorizationGate()
    gate.declare_objective("teste")
    gate.confirm_objective()
    gate.confirm_authorization()
    return gate


class TestRegistrySchema(unittest.TestCase):
    def test_to_openai_schema_shape(self):
        gate = AuthorizationGate()
        reg = ToolRegistry(gate)
        calls = []
        reg.register(
            Tool(
                name="echo",
                description="ecoa",
                parameters={"type": "object", "properties": {}},
                func=lambda a: calls.append(a) or "ok",
            )
        )
        schema = reg.to_openai_schema()
        self.assertEqual(len(schema), 1)
        self.assertEqual(schema[0]["type"], "function")
        self.assertEqual(schema[0]["function"]["name"], "echo")


class TestDispatchBarrier(unittest.TestCase):
    def test_dispatch_blocked_when_idle(self):
        gate = AuthorizationGate()
        reg = ToolRegistry(gate)
        reg.register(Tool(name="echo", description="e", parameters={}, func=lambda a: "ok"))
        with self.assertRaises(GateError):
            reg.dispatch("echo", {})

    def test_dispatch_blocked_in_objective_confirming(self):
        gate = AuthorizationGate()
        gate.declare_objective("x")
        reg = ToolRegistry(gate)
        reg.register(Tool(name="echo", description="e", parameters={}, func=lambda a: "ok"))
        with self.assertRaises(GateError):
            reg.dispatch("echo", {})

    def test_dispatch_allowed_when_running(self):
        gate = _running_gate()
        reg = ToolRegistry(gate)
        calls = []
        reg.register(Tool(name="echo", description="e", parameters={}, func=lambda a: calls.append(a) or "ok"))
        result = reg.dispatch("echo", {"k": 1})
        self.assertEqual(result, "ok")
        self.assertEqual(calls, [{"k": 1}])


class TestDispatchErrors(unittest.TestCase):
    def test_unknown_tool(self):
        gate = _running_gate()
        reg = ToolRegistry(gate)
        with self.assertRaises(ToolNotFoundError):
            reg.dispatch("nao_existe", {})
