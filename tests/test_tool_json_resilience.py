"""Teste da resiliência a JSON malformado nas chamadas de tool."""

import unittest

from src.gate import AuthorizationGate
from src.llm import LLMError
from src.orchestrator import Orchestrator
from src.tools.registry import ToolRegistry


class FailingLLM:
    """Falha N chamadas com erro de JSON malformado e depois responde texto."""

    def __init__(self, fail_times: int):
        self.fail_times = fail_times
        self.calls = 0
        self.last_tools = "UNSET"

    def chat_completion(self, messages, tools=None, max_tokens=2048):
        self.calls += 1
        self.last_tools = tools
        if self.calls <= self.fail_times:
            raise LLMError('HTTP 500: {"error":{"message":"Failed to parse tool call arguments as JSON"}}')
        return {"content": "resposta final", "tool_calls": []}


class TestToolJsonResilience(unittest.TestCase):
    def test_fallback_recovers_without_tools(self):
        gate = AuthorizationGate()
        reg = ToolRegistry(gate)
        # 3 retries + 1 trim-retry falham; a 5ª chamada (fallback) responde.
        llm = FailingLLM(fail_times=4)
        o = Orchestrator(llm=llm, registry=reg, system_prompt="s", max_steps=5,
                         max_history_messages=10, max_context_tokens=1000, max_tokens=100)
        resp = o._chat(tools=[{"type": "function"}])
        self.assertEqual(resp["content"], "resposta final")
        self.assertIsNone(llm.last_tools)  # fallback chamado SEM tools (não gera outra chamada)


if __name__ == "__main__":
    unittest.main()
