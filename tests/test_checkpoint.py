"""Testes do checkpoint de missão (persistência/retomada)."""

import json
import tempfile
import unittest
from pathlib import Path

from src.checkpoint import clear_checkpoint, load_checkpoint, save_checkpoint
from src.gate import AuthorizationGate
from src.orchestrator import Orchestrator
from src.tools.registry import Tool, ToolRegistry


class TestCheckpointFile(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.path = Path(self.d) / "ckpt.json"
        self.addCleanup(clear_checkpoint, self.path)

    def test_roundtrip(self):
        state = {"history": [{"role": "user", "content": "oi"}], "summary": "resumo"}
        save_checkpoint(state, self.path)
        self.assertEqual(load_checkpoint(self.path), state)

    def test_missing_returns_none(self):
        self.assertIsNone(load_checkpoint(self.path))

    def test_corrupt_returns_none(self):
        self.path.write_text("não é json", encoding="utf-8")
        self.assertIsNone(load_checkpoint(self.path))

    def test_clear_removes(self):
        save_checkpoint({"a": 1}, self.path)
        clear_checkpoint(self.path)
        self.assertIsNone(load_checkpoint(self.path))


class TestOrchestratorCheckpoint(unittest.TestCase):
    def _orch(self):
        gate = AuthorizationGate()
        gate.declare_objective("x")
        gate.confirm_objective()
        registry = ToolRegistry(gate)
        registry.register(Tool(name="t", description="s", parameters={}, func=lambda a: "ok"))
        return Orchestrator(None, registry, "sys"), gate

    def test_checkpoint_restore_roundtrip(self):
        orch, _ = self._orch()
        orch.history = [
            {"role": "system", "content": "sys"},
            {"role": "user", "content": "objetivo"},
            {"role": "assistant", "content": "DONE"},
        ]
        orch._summary = "resumo de teste"
        state = orch.checkpoint()
        self.assertIn("history", state)
        self.assertEqual(state["summary"], "resumo de teste")
        # novo orquestrador restaura o estado
        orch2, _ = self._orch()
        orch2.restore(state)
        self.assertEqual(orch2.history, orch.history)
        self.assertEqual(orch2._summary, "resumo de teste")

    def test_restore_missing_fields_is_safe(self):
        orch, _ = self._orch()
        orch.restore({})
        self.assertEqual(orch.history, [])
        self.assertEqual(orch._summary, "")


if __name__ == "__main__":
    unittest.main()
