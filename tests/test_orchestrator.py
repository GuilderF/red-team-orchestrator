"""Testes do loop ReAct com um LLM mockado (sem depender do llama-server)."""

import threading
import unittest
from unittest import mock

from src.gate import AuthorizationGate
from src.llm import LLMError
from src.orchestrator import Orchestrator
from src.tools.registry import Tool, ToolRegistry


class ScriptedLLM:
    """LLM falso que devolve respostas em sequência."""

    def __init__(self, responses):
        self.responses = list(responses)
        self.calls = []

    def chat_completion(self, messages, tools=None, **kw):
        self.calls.append(messages)
        return self.responses.pop(0)


def _tool_call(idx, name, arguments):
    return {
        "id": f"call_{idx}",
        "type": "function",
        "function": {"name": name, "arguments": arguments},
    }


def _armed_gate():
    gate = AuthorizationGate()
    gate.declare_objective("enumerar localhost")
    gate.confirm_objective()
    gate.confirm_authorization(scope={"hosts": ["127.0.0.1"]})
    return gate


class TestReActLoop(unittest.TestCase):
    def test_executes_tool_calls_then_finishes(self):
        gate = _armed_gate()
        registry = ToolRegistry(gate)
        executed = []
        registry.register(
            Tool(
                name="nmap_scan",
                description="scan",
                parameters={},
                func=lambda a: executed.append(a) or "portas: 22,80 abertas",
            )
        )
        registry.register(
            Tool(
                name="http_probe",
                description="probe",
                parameters={},
                func=lambda a: executed.append(a) or "HTTP/1.1 200",
            )
        )

        llm = ScriptedLLM(
            [
                {"content": "", "tool_calls": [_tool_call(1, "nmap_scan", '{"target":"127.0.0.1"}')]},
                {"content": "", "tool_calls": [_tool_call(2, "http_probe", '{"url":"http://127.0.0.1"}')]},
                {"content": "DONE: enumeração concluída.", "tool_calls": []},
            ]
        )

        orch = Orchestrator(llm, registry, "sys", max_steps=10)
        result = orch.run("enumerar localhost", gate)

        self.assertEqual(len(executed), 2)
        self.assertEqual(executed[0], {"target": "127.0.0.1"})
        self.assertEqual(executed[1], {"url": "http://127.0.0.1"})
        self.assertIn("DONE", result["final"])
        self.assertEqual(result["steps"], 3)

    def test_stops_at_max_steps(self):
        gate = _armed_gate()
        registry = ToolRegistry(gate)
        registry.register(
            Tool(name="nmap_scan", description="s", parameters={}, func=lambda a: "x")
        )
        # LLM que nunca para de chamar tools.
        llm = ScriptedLLM(
            [
                {"content": "", "tool_calls": [_tool_call(i, "nmap_scan", '{}')]}
                for i in range(50)
            ]
        )
        orch = Orchestrator(llm, registry, "sys", max_steps=3)
        result = orch.run("loop infinito", gate)
        self.assertEqual(result["steps"], 3)

    def test_repetition_guard_skips_duplicate_call(self):
        gate = _armed_gate()
        registry = ToolRegistry(gate)
        calls = []
        registry.register(
            Tool(name="nmap_scan", description="s", parameters={},
                 func=lambda a: calls.append(a) or "portas: 22,80")
        )
        # LLM que pede a MESMA tool (mesmos args) duas vezes seguidas, depois DONE.
        llm = ScriptedLLM([
            {"content": "", "tool_calls": [_tool_call(1, "nmap_scan", '{"target":"127.0.0.1"}')]},
            {"content": "", "tool_calls": [_tool_call(2, "nmap_scan", '{"target":"127.0.0.1"}')]},
            {"content": "DONE", "tool_calls": []},
        ])
        orch = Orchestrator(llm, registry, "sys", max_steps=10)
        result = orch.run("objetivo", gate)
        self.assertEqual(result["final"], "DONE")
        self.assertEqual(len(calls), 1)  # a tool executou UMA vez
        tool_msgs = [m for m in orch.history if m.get("role") == "tool"]
        self.assertTrue(any("REPETIÇÃO" in (m.get("content") or "") for m in tool_msgs))

    def test_repetition_guard_allows_different_args(self):
        gate = _armed_gate()
        registry = ToolRegistry(gate)
        calls = []
        registry.register(
            Tool(name="nmap_scan", description="s", parameters={},
                 func=lambda a: calls.append(a) or "ok")
        )
        # MESMA tool, MAS argumentos diferentes -> deve executar as duas vezes.
        llm = ScriptedLLM([
            {"content": "", "tool_calls": [_tool_call(1, "nmap_scan", '{"target":"1.1.1.1"}')]},
            {"content": "", "tool_calls": [_tool_call(2, "nmap_scan", '{"target":"2.2.2.2"}')]},
            {"content": "DONE", "tool_calls": []},
        ])
        orch = Orchestrator(llm, registry, "sys", max_steps=10)
        result = orch.run("objetivo", gate)
        self.assertEqual(result["final"], "DONE")
        self.assertEqual(len(calls), 2)  # args diferentes -> 2 execuções

    def test_content_repetition_injects_loop_nudge(self):
        gate = _armed_gate()
        registry = ToolRegistry(gate)
        registry.register(Tool(name="http_probe", description="s", parameters={},
                               func=lambda a: "200"))
        # MESMO texto de planejamento, com tools de args DIFERENTES (o guard de
        # tool-call não pega); o guard de CONTEÚDO deve injetar o nudge.
        llm = ScriptedLLM([
            {"content": "Vou tentar acessar o painel admin.", "tool_calls": [_tool_call(1, "http_probe", '{"target":"a"}')]},
            {"content": "Vou tentar acessar o painel admin.", "tool_calls": [_tool_call(2, "http_probe", '{"target":"b"}')]},
            {"content": "DONE", "tool_calls": []},
        ])
        orch = Orchestrator(llm, registry, "sys", max_steps=10)
        result = orch.run("objetivo", gate)
        self.assertEqual(result["final"], "DONE")
        user_msgs = [m.get("content", "") for m in orch.history if m.get("role") == "user"]
        self.assertTrue(any("LOOP" in c for c in user_msgs))

    def test_stalled_streak_injects_nudge(self):
        gate = _armed_gate()
        registry = ToolRegistry(gate)
        calls = []
        registry.register(Tool(name="http_probe", description="s", parameters={},
                               func=lambda a: calls.append(a) or "200"))
        # MESMA tool+args repetida, mas com TEXTOS diferentes (o guard de conteúdo
        # não dispara); o detector de SEM-PROGRESSO deve injetar o nudge.
        llm = ScriptedLLM([
            {"content": "tentativa 1", "tool_calls": [_tool_call(1, "http_probe", '{"target":"a"}')]},
            {"content": "tentativa 2", "tool_calls": [_tool_call(2, "http_probe", '{"target":"a"}')]},
            {"content": "tentativa 3", "tool_calls": [_tool_call(3, "http_probe", '{"target":"a"}')]},
            {"content": "tentativa 4", "tool_calls": [_tool_call(4, "http_probe", '{"target":"a"}')]},
            {"content": "DONE", "tool_calls": []},
        ])
        orch = Orchestrator(llm, registry, "sys", max_steps=10)
        result = orch.run("objetivo", gate)
        self.assertEqual(result["final"], "DONE")
        self.assertEqual(len(calls), 1)  # a tool executou UMA vez
        user_msgs = [m.get("content", "") for m in orch.history if m.get("role") == "user"]
        self.assertTrue(any("LOOP" in c for c in user_msgs))

    def test_empty_final_answer_retries_with_conciseness_hint(self):
        # O reasoning pode comer o orçamento e a resposta final vir vazia;
        # o loop deve injetar diretiva de concisão e CONTINUAR (não aceitar vazio).
        gate = _armed_gate()
        registry = ToolRegistry(gate)
        llm = ScriptedLLM([
            {"content": "", "tool_calls": []},
            {"content": "Resposta concisa: nada crítico.", "tool_calls": []},
        ])
        orch = Orchestrator(llm, registry, "sys", max_steps=10)
        result = orch.run("objetivo", gate)
        self.assertEqual(result["final"], "Resposta concisa: nada crítico.")
        self.assertEqual(result["steps"], 2)
        user_msgs = [m.get("content", "") for m in orch.history if m.get("role") == "user"]
        self.assertTrue(any("CONCISA" in c for c in user_msgs))

    def test_final_answer_without_tool_calls_ends_immediately(self):
        gate = _armed_gate()
        registry = ToolRegistry(gate)
        llm = ScriptedLLM([{"content": "DONE", "tool_calls": []}])
        orch = Orchestrator(llm, registry, "sys", max_steps=10)
        result = orch.run("nada", gate)
        self.assertEqual(result["steps"], 1)
        self.assertEqual(result["final"], "DONE")

    def test_trims_history_to_token_budget(self):
        gate = _armed_gate()
        registry = ToolRegistry(gate)
        registry.register(
            Tool(name="big", description="s", parameters={},
                 func=lambda a: "x" * 20000)
        )
        llm = ScriptedLLM(
            [
                {"content": "", "tool_calls": [_tool_call(1, "big", '{}')]},
                {"content": "DONE", "tool_calls": []},
            ]
        )
        orch = Orchestrator(llm, registry, "sys", max_steps=5, max_context_tokens=1000)
        result = orch.run("objetivo", gate)
        self.assertEqual(result["final"], "DONE")
        self.assertLessEqual(orch._estimate_tokens(), 1000)
        self.assertEqual(orch.history[0]["role"], "system")
        self.assertEqual(orch.history[1]["role"], "user")

    def test_history_budget_accounts_for_tools_and_context(self):
        gate = _armed_gate()
        registry = ToolRegistry(gate)
        registry.register(
            Tool(name="nmap_scan", description="scan", parameters={}, func=lambda a: "x")
        )
        orch = Orchestrator(
            None, registry, "sys",
            max_context_tokens=10000,
            context_size=16384,
            max_tokens=2048,
        )
        orch._tools_tokens = 1000
        # 16384 - (1000 + 2048 + 256) = 13080 -> min(10000, 13080) = 10000
        self.assertEqual(orch._history_budget(), 10000)
        orch._tools_tokens = 6000
        # 16384 - (6000 + 2048 + 256) = 8080 -> min(10000, 8080) = 8080
        self.assertEqual(orch._history_budget(), 8080)

    def test_gate_block_propagates_out_of_loop(self):
        # Gate NÃO armado => dispatch deve levantar GateError, provando a barreira.
        gate = AuthorizationGate()  # IDLE
        registry = ToolRegistry(gate)
        registry.register(
            Tool(name="nmap_scan", description="s", parameters={}, func=lambda a: "x")
        )
        llm = ScriptedLLM(
            [{"content": "", "tool_calls": [_tool_call(1, "nmap_scan", '{}')]}]
        )
        orch = Orchestrator(llm, registry, "sys", max_steps=10)
        with self.assertRaises(Exception):
            orch.run("objetivo", gate)
        # Nenhuma tool pode ter executado.
        self.assertEqual(gate.state, gate.state.IDLE)

    def test_retries_on_tool_json_parse_error(self):
        # Regressão: quando o servidor rejeita tool args malformados (JSON inválido),
        # o orquestrador deve injetar uma dica corretiva e TENTAR DE NOVO.
        gate = _armed_gate()
        registry = ToolRegistry(gate)

        class FlakyLLM:
            def __init__(self):
                self.calls = 0

            def chat_completion(self, messages, tools=None, **kw):
                self.calls += 1
                if self.calls == 1:
                    raise LLMError(
                        "HTTP 500: Failed to parse tool call arguments as JSON: "
                        "invalid string: missing closing quote"
                    )
                return {"content": "DONE", "tool_calls": []}

        llm = FlakyLLM()
        orch = Orchestrator(llm, registry, "sys", max_steps=10)
        result = orch.run("objetivo", gate)
        self.assertEqual(result["final"], "DONE")
        self.assertEqual(llm.calls, 2)
        # a dica corretiva foi injetada no histórico
        self.assertTrue(
            any(m["role"] == "user" and "JSON" in m["content"] for m in orch.history)
        )

    def test_chat_recovers_after_repeated_json_failures(self):
        # Modelo degradado que falha o JSON 4x seguidas: o _chat deve podar o
        # contexto, pedir a resposta final sem tools e RECUPERAR (não matar a missão).
        gate = _armed_gate()
        registry = ToolRegistry(gate)

        class DegradedLLM:
            def __init__(self):
                self.calls = 0

            def chat_completion(self, messages, tools=None, **kw):
                self.calls += 1
                if self.calls <= 4:
                    raise LLMError("HTTP 500: Failed to parse tool call arguments as JSON")
                return {"content": "DONE", "tool_calls": []}

        llm = DegradedLLM()
        orch = Orchestrator(llm, registry, "sys", max_steps=10)
        result = orch.run("objetivo", gate)
        self.assertEqual(result["final"], "DONE")
        self.assertGreater(llm.calls, 3)  # tentou além do limite normal de 3

    def test_chat_retries_transient_connection_error(self):
        gate = _armed_gate()
        registry = ToolRegistry(gate)

        class FlakyNetLLM:
            def __init__(self):
                self.calls = 0
            def chat_completion(self, messages, tools=None, **kw):
                self.calls += 1
                if self.calls == 1:
                    raise LLMError("Erro de conexão: [Errno 104] Connection reset by peer")
                return {"content": "DONE", "tool_calls": []}

        llm = FlakyNetLLM()
        orch = Orchestrator(llm, registry, "sys", max_steps=10)
        with mock.patch("src.orchestrator.time.sleep"):
            result = orch.run("objetivo", gate)
        self.assertEqual(result["final"], "DONE")
        self.assertEqual(llm.calls, 2)

    def test_does_not_retry_unrelated_error(self):
        # Erros que NÃO são de parse de JSON devem propagar (sem retry).
        gate = _armed_gate()
        registry = ToolRegistry(gate)

        class FailingLLM:
            def chat_completion(self, messages, tools=None, **kw):
                raise LLMError("HTTP 500: outro erro qualquer")

        orch = Orchestrator(FailingLLM(), registry, "sys", max_steps=10)
        with self.assertRaises(LLMError):
            orch.run("objetivo", gate)

    def test_passes_max_tokens_to_llm(self):
        # Regressão: max_tokens do config era ignorado na chamada real, fazendo o
        # llama-server truncar tool calls grandes no meio do JSON (JSON inválido).
        gate = _armed_gate()
        registry = ToolRegistry(gate)

        class CaptureLLM:
            def __init__(self):
                self.seen_kw = {}

            def chat_completion(self, messages, tools=None, **kw):
                self.seen_kw = kw
                return {"content": "DONE", "tool_calls": []}

        llm = CaptureLLM()
        orch = Orchestrator(llm, registry, "sys", max_steps=10, max_tokens=4096)
        orch.run("objetivo", gate)
        self.assertEqual(llm.seen_kw.get("max_tokens"), 4096)

    def test_cancel_event_preset_means_no_steps(self):
        gate = _armed_gate()
        registry = ToolRegistry(gate)
        cancel = threading.Event()
        cancel.set()
        llm = ScriptedLLM([{"content": "DONE", "tool_calls": []}])
        orch = Orchestrator(llm, registry, "sys", max_steps=10, cancel_event=cancel)
        result = orch.run("objetivo", gate)
        self.assertEqual(result["status"], "stopped")
        self.assertEqual(result["steps"], 0)

    def test_cancel_event_stops_between_steps(self):
        gate = _armed_gate()
        registry = ToolRegistry(gate)
        cancel = threading.Event()

        def tool(a):
            cancel.set()  # pede cancelamento DURANTE a execução da tool
            return "ok"

        registry.register(Tool(name="nmap_scan", description="s", parameters={}, func=tool))
        llm = ScriptedLLM(
            [{"content": "", "tool_calls": [_tool_call(i, "nmap_scan", '{}')]} for i in range(50)]
        )
        orch = Orchestrator(llm, registry, "sys", max_steps=50, cancel_event=cancel)
        result = orch.run("objetivo", gate)
        self.assertEqual(result["status"], "stopped")
        self.assertLess(result["steps"], 50)

    def test_trimming_folds_discarded_context_into_summary(self):
        gate = _armed_gate()
        registry = ToolRegistry(gate)
        registry.register(
            Tool(name="big", description="s", parameters={}, func=lambda a: "x" * 20000)
        )
        llm = ScriptedLLM(
            [
                {"content": "", "tool_calls": [_tool_call(1, "big", '{}')]},
                {"content": "", "tool_calls": [_tool_call(2, "big", '{}')]},
                {"content": "DONE", "tool_calls": []},
            ]
        )
        orch = Orchestrator(llm, registry, "sys", max_steps=5, max_context_tokens=1000)
        result = orch.run("objetivo", gate)
        self.assertEqual(result["final"], "DONE")
        # O resumo foi injetado com o contexto dos passos descartados.
        self.assertTrue(
            any(
                m.get("role") == "user"
                and (m.get("content") or "").startswith("[resumo da missão")
                for m in orch.history
            )
        )
        self.assertIn("big", orch._summary)

    def test_trimming_leaves_no_orphan_tool_message(self):
        gate = _armed_gate()
        registry = ToolRegistry(gate)
        registry.register(
            Tool(name="big", description="s", parameters={}, func=lambda a: "x" * 5000)
        )
        llm = ScriptedLLM(
            [
                {"content": "", "tool_calls": [_tool_call(i, "big", '{}')]}
                for i in range(8)
            ]
        )
        orch = Orchestrator(llm, registry, "sys", max_steps=8, max_context_tokens=800)
        orch.run("objetivo", gate)
        # Estrutura válida: nenhuma mensagem 'tool' órfã (sem assistant tool_calls antes).
        for i, m in enumerate(orch.history):
            if m.get("role") == "tool":
                self.assertGreater(i, 0)
                self.assertIn("tool_calls", orch.history[i - 1])


class TestDigestMsg(unittest.TestCase):
    def test_includes_tool_args(self):
        # Regressão anti-loop: o resumo (que substitui o contexto podado) deve
        # registrar os ARGUMENTOS da tool, não só o nome — senão o modelo esquece
        # O QUE já testou e repete.
        orch = Orchestrator(None, ToolRegistry(_armed_gate()), "sys")
        m = {"role": "assistant", "tool_calls": [
            _tool_call(1, "disassemble", '{"path": "targets/x/nginx", "target": "ngx_unix_recv"}')
        ]}
        d = orch._digest_msg(m)
        self.assertIn("disassemble", d)
        self.assertIn("ngx_unix_recv", d)
        self.assertIn("target=", d)

    def test_tool_result_digest(self):
        orch = Orchestrator(None, ToolRegistry(_armed_gate()), "sys")
        m = {"role": "tool", "name": "bin_info", "content": "ELF 64-bit PIE"}
        d = orch._digest_msg(m)
        self.assertIn("bin_info", d)
        self.assertIn("ELF 64-bit PIE", d)


if __name__ == "__main__":
    unittest.main()
