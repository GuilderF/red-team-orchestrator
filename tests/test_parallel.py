"""Testes do paralelismo do orquestrador (parallel_delegate + multi_host_scan)."""

import unittest
from unittest import mock

from src.gate import AuthorizationGate
from src.tools.parallel import multi_host_scan_tool, parallel_delegate_tool
from src.tools.registry import Tool, ToolRegistry


def _gate_running() -> AuthorizationGate:
    g = AuthorizationGate()
    g.declare_objective("teste")
    g.confirm_objective()
    return g


class TestParallelDelegate(unittest.TestCase):
    def _ctx(self):
        return {
            "llm": object(),
            "registry": ToolRegistry(AuthorizationGate()),
            "gate": _gate_running(),
        }

    def test_missing_tasks(self):
        self.assertIn("ERRO", parallel_delegate_tool({}, self._ctx()))

    def test_runs_personas_parallel(self):
        with mock.patch("src.subagent.run_subagent") as rs:
            rs.side_effect = [("resumo recon", "done", None), ("resumo web", "done", None)]
            out = parallel_delegate_tool(
                {"tasks": [
                    {"persona": "recon", "objective": "host A"},
                    {"persona": "web", "objective": "host B"},
                ]},
                self._ctx(),
            )
        self.assertIn("resumo recon", out)
        self.assertIn("resumo web", out)
        self.assertIn("[recon]", out)
        self.assertIn("[web]", out)
        self.assertEqual(rs.call_count, 2)

    def test_unknown_persona(self):
        out = parallel_delegate_tool({"tasks": [{"persona": "x", "objective": "a"}]}, self._ctx())
        self.assertIn("ERRO", out)

    def test_custom_tools(self):
        with mock.patch("src.subagent.run_subagent") as rs:
            rs.return_value = ("ok", "done", None)
            out = parallel_delegate_tool(
                {"tasks": [{"tools": ["nmap_scan"], "objective": "scan"}]},
                self._ctx(),
            )
        self.assertIn("ok", out)
        self.assertIn("[custom]", out)


class TestMultiHostScan(unittest.TestCase):
    def _ctx(self):
        reg = ToolRegistry(AuthorizationGate())
        reg.register(Tool(
            name="probe", description="p", parameters={},
            func=lambda a: f"ok:{a['target']}", target_arg="target",
        ))
        return {"registry": reg, "gate": _gate_running()}

    def test_scans_all_hosts(self):
        out = multi_host_scan_tool(
            {"hosts": ["1.1.1.1", "2.2.2.2"], "tool": "probe"}, self._ctx()
        )
        self.assertIn("ok:1.1.1.1", out)
        self.assertIn("ok:2.2.2.2", out)

    def test_unknown_tool(self):
        out = multi_host_scan_tool({"hosts": ["1.1.1.1"], "tool": "nope"}, self._ctx())
        self.assertIn("ERRO", out)

    def test_missing_args(self):
        self.assertIn("ERRO", multi_host_scan_tool({}, self._ctx()))

    def test_string_hosts(self):
        out = multi_host_scan_tool({"hosts": "1.1.1.1,2.2.2.2", "tool": "probe"}, self._ctx())
        self.assertIn("ok:1.1.1.1", out)
        self.assertIn("ok:2.2.2.2", out)
