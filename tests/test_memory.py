"""Teste da janela deslizante de contexto (Task 8)."""

import unittest

from src.gate import AuthorizationGate
from src.orchestrator import Orchestrator
from src.tools.registry import Tool, ToolRegistry


class RecordingLLM:
    def __init__(self, responses):
        self.responses = list(responses)
        self.seen_histories = []

    def chat_completion(self, messages, tools=None, **kw):
        self.seen_histories.append(list(messages))
        return self.responses.pop(0)


def _armed_gate():
    gate = AuthorizationGate()
    gate.declare_objective("x")
    gate.confirm_objective()
    gate.confirm_authorization()
    return gate


class TestHistoryWindow(unittest.TestCase):
    def test_history_is_trimmed_to_window(self):
        gate = _armed_gate()
        registry = ToolRegistry(gate)
        registry.register(
            Tool(name="nmap_scan", description="s", parameters={}, func=lambda a: "out")
        )

        # Sempre chama uma tool -> histórico cresce a cada passo.
        def tool_call(i):
            return {
                "id": f"c{i}",
                "type": "function",
                "function": {"name": "nmap_scan", "arguments": "{}"},
            }

        responses = [{"content": "", "tool_calls": [tool_call(i)]} for i in range(10)]
        responses.append({"content": "DONE", "tool_calls": []})
        llm = RecordingLLM(responses)

        orch = Orchestrator(llm, registry, "sys", max_steps=50, max_history_messages=6)
        orch.run("x", gate)

        # A primeira mensagem de TODAS as chamadas deve ser sempre o system prompt.
        for hist in llm.seen_histories:
            self.assertEqual(hist[0]["role"], "system")
            self.assertLessEqual(len(hist), 6, "janela excedida")

    def test_no_window_when_unset(self):
        gate = _armed_gate()
        registry = ToolRegistry(gate)
        llm = RecordingLLM([{"content": "DONE", "tool_calls": []}])
        orch = Orchestrator(llm, registry, "sys", max_steps=10, max_history_messages=None)
        orch.run("x", gate)
        # 1 system + 1 user + 1 assistant final = 3 mensagens, sem poda.
        self.assertEqual(len(orch.history), 3)


if __name__ == "__main__":
    unittest.main()
