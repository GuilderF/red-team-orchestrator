"""Testes dos sub-agentes (delegate_agent / run_subagent)."""

import unittest
from unittest import mock

from src.gate import AuthorizationGate
from src.subagent import PERSONAS, build_agent_tools, delegate_agent_tool, run_subagent, self_correct_tool
from src.tools.registry import Tool, ToolRegistry


class FakeLLM:
    def __init__(self, responses):
        self.responses = list(responses)
        self.calls = 0

    def chat_completion(self, messages, tools=None, max_tokens=1024):
        self.calls += 1
        return self.responses.pop(0)


def _registry():
    gate = AuthorizationGate()
    gate.declare_objective("teste")
    gate.confirm_objective()
    reg = ToolRegistry(gate)
    reg.register(Tool(name="probe", description="probe",
                      parameters={"type": "object", "properties": {}},
                      target_arg=None, func=lambda a: "probe:ok"))
    reg.register(Tool(name="secret", description="secret",
                      parameters={"type": "object", "properties": {}},
                      target_arg=None, func=lambda a: "secret:ok"))
    return gate, reg


class TestSubAgent(unittest.TestCase):
    def test_subset_filters(self):
        gate, reg = _registry()
        sub = reg.subset(["probe"])
        self.assertEqual(sub.names(), ["probe"])
        self.assertNotIn("secret", sub.names())

    def test_run_subagent_returns_final(self):
        gate, reg = _registry()
        llm = FakeLLM([
            {"content": "", "tool_calls": [{"function": {"name": "probe", "arguments": "{}"}}]},
            {"content": "resumo final do host", "tool_calls": []},
        ])
        final, status, _ = run_subagent(llm, reg, gate, "recon do host X", ["probe"], max_steps=5)
        self.assertEqual(final, "resumo final do host")
        self.assertEqual(status, "done")

    def test_run_subagent_unknown_tools(self):
        gate, reg = _registry()
        llm = FakeLLM([])
        final, status, _ = run_subagent(llm, reg, gate, "x", ["nao-existe"], max_steps=5)
        self.assertEqual(status, "error")
        self.assertIn("ERRO", final)


class TestBuildAgentTools(unittest.TestCase):
    def test_registers_with_coder(self):
        gate = AuthorizationGate()
        reg = ToolRegistry(gate)
        build_agent_tools(reg, FakeLLM([]), gate, coder_llm=FakeLLM([]))
        self.assertIn("delegate_agent", reg.names())
        self.assertIn("develop_exploit", reg.names())
        self.assertIn("self_correct", reg.names())

    def test_registers_without_coder(self):
        gate = AuthorizationGate()
        reg = ToolRegistry(gate)
        build_agent_tools(reg, FakeLLM([]), gate)
        self.assertIn("develop_exploit", reg.names())
        self.assertIn("self_correct", reg.names())


class TestSelfCorrect(unittest.TestCase):
    def test_missing_args(self):
        ctx = {"llm": FakeLLM([]), "gate": AuthorizationGate(), "registry": ToolRegistry(AuthorizationGate())}
        self.assertIn("ERRO", self_correct_tool({}, ctx))
        self.assertIn("ERRO", self_correct_tool({"attempt": "x"}, ctx))

    def test_delegates_to_subagent(self):
        gate, reg = _registry()
        llm = FakeLLM([])
        ctx = {"llm": llm, "gate": gate, "registry": reg, "coder_llm": llm}
        with mock.patch("src.subagent.run_subagent",
                        return_value=("corrigido: faltava aspas", "done", None)) as rs:
            out = self_correct_tool(
                {"attempt": "curl http://x?a=1&b=2", "error": "empty query", "goal": "buscar hosts"},
                ctx,
            )
        self.assertIn("self_correct", out)
        self.assertIn("corrigido", out)
        rs.assert_called_once()
        self.assertEqual(rs.call_args.args[4], ["run_command", "write_file"])


class TestPersonas(unittest.TestCase):
    def test_persona_unknown(self):
        gate, reg = _registry()
        ctx = {"llm": FakeLLM([]), "gate": gate, "registry": reg}
        out = delegate_agent_tool({"objective": "x", "persona": "invalida"}, ctx)
        self.assertIn("ERRO", out)

    def test_persona_uses_predefined_tools_and_prompt(self):
        gate, reg = _registry()
        ctx = {"llm": FakeLLM([]), "gate": gate, "registry": reg}
        with mock.patch("src.subagent.run_subagent",
                        return_value=("resumo do recon", "done", None)) as rs:
            out = delegate_agent_tool({"objective": "recon host X", "persona": "recon"}, ctx)
        self.assertIn("Sub-agente concluído", out)
        self.assertEqual(rs.call_args.args[4], PERSONAS["recon"]["tools"])
        sp = rs.call_args.kwargs.get("system_prompt")
        assert sp is not None
        self.assertIn("RECONHECIMENTO", sp)
        self.assertIn("recon host X", sp)

    def test_tools_without_persona(self):
        gate, reg = _registry()
        ctx = {"llm": FakeLLM([]), "gate": gate, "registry": reg}
        with mock.patch("src.subagent.run_subagent",
                        return_value=("ok", "done", None)) as rs:
            delegate_agent_tool({"objective": "x", "tools": ["probe"]}, ctx)
        self.assertEqual(rs.call_args.args[4], ["probe"])
        self.assertIsNone(rs.call_args.kwargs.get("system_prompt"))


if __name__ == "__main__":
    unittest.main()
