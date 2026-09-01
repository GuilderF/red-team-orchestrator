"""Testes do worker (delegação de subtarefas) com client fake."""

import unittest

from src.gate import AuthorizationGate
from src.llm import LLMError
from src.tools.registry import ToolRegistry
from src.worker import Worker, build_worker_tools


class FakeClient:
    def __init__(self, content="resposta do worker"):
        self.content = content
        self.calls = []

    def chat_completion(self, messages, **kw):
        self.calls.append(messages)
        return {"content": self.content, "tool_calls": []}


def _running_gate():
    gate = AuthorizationGate()
    gate.declare_objective("x")
    gate.confirm_objective()
    gate.confirm_authorization(scope={"hosts": ["127.0.0.1"]})
    return gate


class TestWorker(unittest.TestCase):
    def test_run_subtask(self):
        w = Worker(client=FakeClient("ok"))
        self.assertEqual(w.run_subtask("resuma X"), "ok")

    def test_delegate_tool_registers(self):
        reg = ToolRegistry(AuthorizationGate())
        build_worker_tools(reg, Worker(client=FakeClient()))
        self.assertIn("delegate_subtask", reg.names())

    def test_delegate_tool_returns_worker_output(self):
        reg = ToolRegistry(_running_gate())
        build_worker_tools(reg, Worker(client=FakeClient("resumo conciso")))
        out = reg.dispatch("delegate_subtask", {"prompt": "resuma isso"})
        self.assertEqual(out, "resumo conciso")

    def test_delegate_error_handling(self):
        class Boom:
            def chat_completion(self, messages, **kw):
                raise LLMError("conexão recusada")

        reg = ToolRegistry(_running_gate())
        build_worker_tools(reg, Worker(client=Boom()))
        out = reg.dispatch("delegate_subtask", {"prompt": "x"})
        self.assertIn("ERRO", out)


if __name__ == "__main__":
    unittest.main()
