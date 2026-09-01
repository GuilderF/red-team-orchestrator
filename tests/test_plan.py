"""Testes das tools de planejamento (plan-first)."""

import tempfile
import unittest
from pathlib import Path

from src.findings import init_store
from src.gate import AuthorizationGate
from src.tools.plan import (
    build_plan_tools,
    complete_step_tool,
    plan_status_tool,
    set_plan_tool,
)
from src.tools.registry import ToolRegistry


class TestPlan(unittest.TestCase):
    def setUp(self):
        d = tempfile.mkdtemp()
        self.store = init_store(Path(d) / "f.db")
        self.addCleanup(self.store.close)

    def test_set_plan_list(self):
        out = set_plan_tool({"steps": ["a", "b", "a"]})
        self.assertIn("2 passo(s)", out)
        self.assertEqual(len(self.store.get_plan()), 2)

    def test_set_plan_string(self):
        set_plan_tool({"steps": "descobrir hosts\nvarrer portas; rodar nuclei"})
        self.assertEqual(len(self.store.get_plan()), 3)

    def test_empty_steps(self):
        self.assertIn("ERRO", set_plan_tool({"steps": []}))

    def test_complete_step(self):
        set_plan_tool({"steps": ["a", "b"]})
        self.assertEqual(complete_step_tool({"step": "a"}), "Passo concluído: a")
        self.assertTrue(self.store.get_plan()[0]["done"])
        self.assertFalse(self.store.get_plan()[1]["done"])

    def test_complete_unknown_step(self):
        set_plan_tool({"steps": ["a"]})
        self.assertIn("não encontrado", complete_step_tool({"step": "z"}))

    def test_plan_status(self):
        set_plan_tool({"steps": ["a", "b"]})
        complete_step_tool({"step": "a"})
        out = plan_status_tool({})
        self.assertIn("1/2", out)
        self.assertIn("[x] a", out)
        self.assertIn("[ ] b", out)

    def test_plan_status_empty(self):
        self.assertIn("nenhum plano", plan_status_tool({}))

    def test_clear_resets_plan(self):
        set_plan_tool({"steps": ["a"]})
        self.store.clear()
        self.assertEqual(self.store.get_plan(), [])

    def test_registered(self):
        reg = ToolRegistry(AuthorizationGate())
        build_plan_tools(reg)
        self.assertIn("set_plan", reg.names())
        self.assertIn("plan_status", reg.names())
        self.assertIn("complete_step", reg.names())


if __name__ == "__main__":
    unittest.main()
