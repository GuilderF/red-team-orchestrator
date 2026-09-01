"""Testes do MissionLogger (trace de missão) e da integração com o orquestrador."""

import json
import tempfile
import unittest
from pathlib import Path

from src.findings import init_store
from src.gate import AuthorizationGate
from src.mission_log import MissionLogger
from src.orchestrator import Orchestrator
from src.tools.registry import Tool, ToolRegistry


class TestMissionLogger(unittest.TestCase):
    def test_writes_json_trace(self):
        d = tempfile.mkdtemp()
        logger = MissionLogger(model="m1", config={"max_steps": 3}, log_dir=d)
        logger.start("enumerar localhost")
        logger.step(
            1,
            "vou escanear",
            [{"name": "nmap_scan", "arguments": {"target": "127.0.0.1"}}],
            [{"name": "nmap_scan", "output": "portas 22,80"}],
        )
        logger.set_final("DONE")
        path = logger.finish("done", 2, report="relatório final")
        self.assertIsNotNone(path)
        data = json.loads(Path(path).read_text())
        self.assertEqual(data["objective"], "enumerar localhost")
        self.assertEqual(data["model"], "m1")
        self.assertEqual(data["status"], "done")
        self.assertEqual(data["total_steps"], 2)
        self.assertEqual(len(data["steps"]), 1)
        self.assertEqual(data["steps"][0]["tool_calls"][0]["name"], "nmap_scan")
        self.assertEqual(data["final"], "DONE")
        self.assertEqual(data["report"], "relatório final")


class TestOrchestratorLogging(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.mkdtemp()
        self._store = init_store(Path(self._tmp) / "f.db")
        self.addCleanup(self._store.close)

    def test_run_writes_mission_log(self):
        d = tempfile.mkdtemp()
        logger = MissionLogger(model="m1", log_dir=d)
        gate = AuthorizationGate()
        gate.declare_objective("x")
        gate.confirm_objective()
        registry = ToolRegistry(gate)
        registry.register(
            Tool(name="nmap_scan", description="s", parameters={}, func=lambda a: "ok")
        )

        class SeqLLM:
            def __init__(self):
                self.i = 0

            def chat_completion(self, messages, tools=None, **kw):
                self.i += 1
                if self.i == 1:
                    return {
                        "content": "",
                        "reasoning_content": "escaneando o alvo",
                        "tool_calls": [
                            {
                                "id": "c1",
                                "type": "function",
                                "function": {"name": "nmap_scan", "arguments": '{"target":"127.0.0.1"}'},
                            }
                        ],
                    }
                return {"content": "DONE", "reasoning_content": "", "tool_calls": []}

        orch = Orchestrator(SeqLLM(), registry, "sys", max_steps=5, logger=logger)
        orch.run("enumerar localhost", gate)

        files = list(Path(d).glob("*.json"))
        self.assertEqual(len(files), 1)
        data = json.loads(files[0].read_text())
        self.assertEqual(data["status"], "done")
        self.assertEqual(data["total_steps"], 2)
        self.assertEqual(len(data["steps"]), 1)
        self.assertEqual(data["steps"][0]["reasoning"], "escaneando o alvo")
        self.assertEqual(data["steps"][0]["tool_calls"][0]["name"], "nmap_scan")
        self.assertEqual(data["final"], "DONE")

    def test_error_is_logged(self):
        d = tempfile.mkdtemp()
        logger = MissionLogger(model="m1", log_dir=d)
        gate = AuthorizationGate()  # IDLE => dispatch bloqueia
        registry = ToolRegistry(gate)
        registry.register(
            Tool(name="nmap_scan", description="s", parameters={}, func=lambda a: "x")
        )

        class ToolCallLLM:
            def chat_completion(self, messages, tools=None, **kw):
                return {
                    "content": "",
                    "reasoning_content": "",
                    "tool_calls": [
                        {
                            "id": "c1",
                            "type": "function",
                            "function": {"name": "nmap_scan", "arguments": '{}'},
                        }
                    ],
                }

        orch = Orchestrator(ToolCallLLM(), registry, "sys", max_steps=5, logger=logger)
        with self.assertRaises(Exception):
            orch.run("objetivo", gate)

        files = list(Path(d).glob("*.json"))
        self.assertEqual(len(files), 1)
        data = json.loads(files[0].read_text())
        self.assertEqual(data["status"], "gate_blocked")
        self.assertTrue(data["errors"])


if __name__ == "__main__":
    unittest.main()
