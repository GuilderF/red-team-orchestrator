"""Loop ReAct do orquestrador: planejar -> agir -> observar -> refletir."""

from __future__ import annotations

import json
import threading
from typing import Any, Callable, Protocol

from src.gate import AuthorizationGate, GateError
from src.findings import get_store
from src.llm import LLMError
from src.tools.registry import ToolRegistry


class LLM(Protocol):
    def chat_completion(self, messages, tools=None, **kw) -> dict[str, Any]: ...


ProgressFn = Callable[[str, str], None]


class Orchestrator:
    def __init__(
        self,
        llm: LLM,
        registry: ToolRegistry,
        system_prompt: str,
        max_steps: int = 20,
        max_history_messages: int | None = None,
        max_context_tokens: int | None = None,
        progress: ProgressFn | None = None,
        context_size: int | None = None,
        max_tokens: int = 2048,
        logger: Any = None,
        cancel_event: threading.Event | None = None,
    ):
        self.llm = llm
        self.registry = registry
        self.system_prompt = system_prompt
        self.max_steps = max_steps
        self.max_history_messages = max_history_messages
        self.max_context_tokens = max_context_tokens
        self.progress = progress
        self.context_size = context_size
        self.max_tokens = max_tokens
        self.logger = logger
        self.cancel_event = cancel_event
        self._tools_tokens = 0
        self.history: list[dict[str, Any]] = []

    def _emit(self, event: str, detail: str = "") -> None:
        if self.progress:
            self.progress(event, detail)

    def _estimate_obj_tokens(self, obj: Any) -> int:
        """Estimativa conservadora de tokens (json // 3 chars/token).

        Usa //3 (não //4) para SUPERESTIMAR e podar mais cedo — evita estourar
        o contexto do llama-server, que conta com o tokenizer real.
        """
        total = 0
        for m in obj:
            try:
                total += max(1, len(json.dumps(m, ensure_ascii=False)) // 3)
            except (TypeError, ValueError):
                total += 8
        return total

    def _estimate_tokens(self) -> int:
        """Estimativa de tokens do histórico."""
        return self._estimate_obj_tokens(self.history)

    def _trim_history(self) -> None:
        """Janela deslizante: por nº de mensagens e por orçamento de tokens.

        Preserva o system prompt (índice 0) e o objetivo do usuário (índice 1);
        remove as mensagens mais antigas do "meio" até caber no contexto. O
        orçamento desconta o schema de tools e a reserva de saída, para que o
        prompt REAL (histórico + tools + max_tokens) caiba em n_ctx do server.
        """
        if self.max_history_messages is not None:
            limit = self.max_history_messages
            if len(self.history) > limit and self.history and self.history[0]["role"] == "system":
                self.history = [self.history[0]] + self.history[-(limit - 1):]
        budget = self._history_budget()
        if budget is None:
            return
        while len(self.history) > 2 and self._estimate_tokens() > budget:
            self.history.pop(2)

    def _history_budget(self) -> int | None:
        """Orçamento de tokens para o histórico, descontando tools + saída."""
        if self.max_context_tokens is None:
            return None
        if self.context_size is not None:
            overhead = self._tools_tokens + self.max_tokens + 256
            return min(self.max_context_tokens, max(0, self.context_size - overhead))
        return self.max_context_tokens

    _TOOL_JSON_HINT = (
        "A chamada de ferramenta anterior falhou: os argumentos não eram JSON válido "
        "(quebra de linha ou aspas sem escape). Gere a tool call de novo com argumentos "
        "em JSON VÁLIDO — escape quebras de linha como \\n e evite heredoc dentro dos "
        "argumentos. Para conteúdo multi-linha no run_command, use 'printf' com \\n "
        "explícito ou uma linha única com ';'."
    )

    def _chat(self, tools: list[dict[str, Any]]):
        """chat_completion com retry quando o servidor rejeita tool args malformados."""
        for _ in range(3):
            try:
                return self.llm.chat_completion(self.history, tools=tools)
            except LLMError as e:
                msg = str(e).lower()
                if "parse tool call" not in msg and "json" not in msg:
                    raise
                self.history.append({"role": "user", "content": self._TOOL_JSON_HINT})
        raise LLMError("falhas repetidas ao validar os argumentos da tool (JSON inválido).")

    def run(
        self,
        objective: str,
        gate: AuthorizationGate,
        resume: bool = False,
    ) -> dict[str, Any]:
        """Executa o loop até DONE, resposta final ou max_steps.

        A barreira de autorização é imposta dentro de registry.dispatch()
        (gate.assert_can_execute), não aqui.

        Se `resume` for True e já houver histórico, acrescenta `objective` como
        uma nova mensagem do usuário (continuação da conversa, mantendo o
        contexto anterior) em vez de recomeçar do zero.
        """
        if resume and self.history:
            self.history.append({"role": "user", "content": objective})
        else:
            self.history = [
                {"role": "system", "content": self.system_prompt},
                {"role": "user", "content": objective},
            ]
        # Pré-calcula o custo do schema de tools (constante) para descontar do
        # orçamento do histórico e não estourar o contexto do llama-server.
        self._tools_tokens = self._estimate_obj_tokens(self.registry.to_openai_schema())
        steps = 0
        final = ""
        status = "done"
        if self.logger is not None:
            self.logger.start(objective)

        try:
            while steps < self.max_steps:
                if self.cancel_event is not None and self.cancel_event.is_set():
                    status = "stopped"
                    self._emit("stopped", "")
                    break
                steps += 1
                self._trim_history()
                self._emit("thinking", f"{steps}/{self.max_steps}")
                tools = self.registry.to_openai_schema()
                resp = self._chat(tools)
                if self.cancel_event is not None and self.cancel_event.is_set():
                    # Cancelado enquanto o modelo pensava: NÃO executa as tools
                    # que ele acabou de pedir.
                    status = "stopped"
                    self._emit("stopped", "")
                    break
                content = (resp.get("content") or "").strip()
                reasoning = resp.get("reasoning_content") or ""
                tool_calls = resp.get("tool_calls") or []
                step_calls: list[dict[str, Any]] = []
                step_results: list[dict[str, Any]] = []

                if tool_calls:
                    assistant_msg: dict[str, Any] = {"role": "assistant"}
                    if content:
                        assistant_msg["content"] = content
                    assistant_msg["tool_calls"] = tool_calls
                    self.history.append(assistant_msg)

                    for tc in tool_calls:
                        fn = tc.get("function", {})
                        name = fn.get("name", "")
                        raw_args = fn.get("arguments") or "{}"
                        if isinstance(raw_args, dict):
                            args = raw_args
                        else:
                            try:
                                args = json.loads(raw_args)
                            except json.JSONDecodeError:
                                args = {}
                        self._emit("tool_call", f"{name} {json.dumps(args, ensure_ascii=False)}")
                        # dispatch() impõe o gate; GateError propaga (bloqueio).
                        observation = self.registry.dispatch(name, args)
                        self._emit("tool_result", observation)
                        step_calls.append({"name": name, "arguments": args})
                        step_results.append({"name": name, "output": observation})
                        self.history.append(
                            {
                                "role": "tool",
                                "tool_call_id": tc.get("id", str(len(self.history))),
                                "name": name,
                                "content": observation,
                            }
                        )
                else:
                    self.history.append({"role": "assistant", "content": content})
                    final = content
                    self._emit("final", content)
                    break

                if self.logger is not None:
                    self.logger.step(steps, reasoning, step_calls, step_results)
            else:
                status = "max_steps"
            return {"final": final, "steps": steps, "history": self.history, "status": status}
        except GateError as e:
            status = "gate_blocked"
            if self.logger is not None:
                self.logger.add_error(str(e))
            raise
        except LLMError as e:
            status = "error"
            if self.logger is not None:
                self.logger.add_error(str(e))
            raise
        finally:
            if self.logger is not None:
                self.logger.set_final(final)
                self.logger.finish(status, steps, report=get_store().report())
