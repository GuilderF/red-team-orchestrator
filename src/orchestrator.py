"""Loop ReAct do orquestrador: planejar -> agir -> observar -> refletir."""

from __future__ import annotations

import json
import threading
import time
from typing import Any, Callable, Protocol

from src.gate import AuthorizationGate, GateError
from src.findings import get_store
from src.guard import guard_tool_output
from src.compress import compress_tool_output
from src.llm import LLMError
from src.tools.registry import ToolRegistry


class LLM(Protocol):
    def chat_completion(self, messages, tools=None, **kw) -> dict[str, Any]: ...


ProgressFn = Callable[[str, str], None]


class Orchestrator:
    _SUMMARY_HEADER = "[resumo da missão até agora]"
    _SUMMARY_MAX = 2400
    _LOOP_NUDGE = (
        "⚠️ [LOOP] Você repetiu este mesmo plano/texto e não progrediu. "
        "PARE de repetir. Liste em tópicos o que já tentou, e então FINALIZE "
        "com a resposta final OU mude para uma etapa totalmente diferente."
    )
    _STALL_LIMIT = 3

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
        self._summary = ""
        self._seen_calls: dict[str, tuple[int, str]] = {}
        self._seen_contents: dict[str, int] = {}
        self._stalled_streak = 0

    def _emit(self, event: str, detail: str = "") -> None:
        if self.progress:
            self.progress(event, detail)

    def checkpoint(self) -> dict[str, Any]:
        """Estado serializável da conversa (histórico + resumo) para retomada."""
        return {"history": self.history, "summary": self._summary}

    def restore(self, state: dict[str, Any]) -> None:
        """Restaura o estado de um checkpoint (histórico + resumo)."""
        self.history = list(state.get("history") or [])
        self._summary = str(state.get("summary") or "")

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

    def _call_key(self, name: str, args: dict) -> str:
        """Chave canônica de uma tool call (nome + args) para detectar repetição."""
        try:
            return name + ":" + json.dumps(args, sort_keys=True, ensure_ascii=False)
        except (TypeError, ValueError):
            return name + ":" + repr(args)

    def _trim_history(self) -> None:
        """Janela deslizante + sumarização do contexto descartado.

        Preserva o system prompt (índice 0) e o objetivo do usuário (índice 1);
        em vez de DESCARTA puro, dobra os turnos mais antigos (assistant +
        tool_results) num RESUMO compacto e o injeta na posição 2. Assim o modelo
        não perde o que já foi feito quando o contexto aperta — só perde a
        verbosidade. O orçamento desconta o schema de tools, a reserva de saída
        E o resumo, para que o prompt real caiba em n_ctx do server.
        """
        if self.max_history_messages is not None:
            limit = self.max_history_messages
            if len(self.history) > limit and self.history and self.history[0]["role"] == "system":
                # Reserva 1 slot para o resumo que será (re)injetado no fim deste
                # método, para que o histórico enviado ao LLM nunca exceda `limit`.
                target = limit - 1
                while len(self.history) > target:
                    if not self._drop_oldest_turn():
                        break
        budget = self._history_budget()
        if budget is not None:
            while len(self.history) > 2 and (self._estimate_tokens() + self._summary_tokens()) > budget:
                if not self._drop_oldest_turn():
                    break
        self._inject_summary()

    # ------------------------------------------------------------------
    # Sumarização (preserva o contexto descartado em vez de apagar)
    # ------------------------------------------------------------------
    def _is_summary_msg(self, m: dict[str, Any]) -> bool:
        c = m.get("content")
        return isinstance(c, str) and c.startswith(self._SUMMARY_HEADER)

    def _summary_tokens(self) -> int:
        return max(1, len(self._summary) // 3)

    @staticmethod
    def _compact_args(args: dict) -> str:
        if not args:
            return ""
        parts = []
        for k, v in args.items():
            s = json.dumps(v, ensure_ascii=False)
            if len(s) > 48:
                s = s[:45] + "..."
            parts.append(f"{k}={s}")
        return "(" + ", ".join(parts) + ")"

    def _digest_msg(self, m: dict[str, Any]) -> str:
        role = m.get("role")
        if role == "assistant":
            tcs = m.get("tool_calls") or []
            if tcs:
                descs = []
                for tc in tcs:
                    fn = tc.get("function", {})
                    name = fn.get("name", "?")
                    raw = fn.get("arguments") or "{}"
                    if isinstance(raw, str):
                        try:
                            raw = json.loads(raw)
                        except json.JSONDecodeError:
                            raw = {}
                    descs.append(name + self._compact_args(raw))
                return "chamou tool: " + "; ".join(descs)
            c = (m.get("content") or "").strip()
            return c[:140] if c else ""
        if role == "tool":
            name = m.get("name", "tool")
            c = (m.get("content") or "").strip()
            return f"resultado de {name}: {c[:300]}"
        if role == "user":
            c = (m.get("content") or "").strip()
            return c[:140] if c else ""
        return ""

    def _fold(self, m: dict[str, Any]) -> None:
        if self._is_summary_msg(m):
            return
        d = self._digest_msg(m)
        if d:
            self._summary += "  - " + d + "\n"
            if len(self._summary) > self._SUMMARY_MAX:
                self._summary = self._summary[-self._SUMMARY_MAX:]

    def _inject_summary(self) -> None:
        if not self._summary.strip():
            return
        sm = {"role": "user", "content": self._SUMMARY_HEADER + "\n" + self._summary.rstrip()}
        for i in range(2, len(self.history)):
            if self._is_summary_msg(self.history[i]):
                self.history[i] = sm
                return
        self.history.insert(2, sm)

    def _drop_oldest_turn(self) -> bool:
        """Remove o turno mais antigo (a partir do índice 2), dobrando-o no resumo.

        Um "turno" = mensagem assistant (+ tool_calls) seguida das mensagens tool
        correspondentes. Remove o bloco inteiro para nunca deixar uma mensagem
        'tool' órfã (sem a assistant tool_calls que a precedeu). Devolve False se
        não havia mais nada para remover.
        """
        if len(self.history) <= 2:
            return False
        if self._is_summary_msg(self.history[2]):
            del self.history[2]
            return True
        self._fold(self.history[2])
        del self.history[2]
        while len(self.history) > 2 and self.history[2].get("role") == "tool":
            self._fold(self.history[2])
            del self.history[2]
        return True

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
        "(aspas sem escape ou string truncada). Refaça MAIS CURTA e com JSON válido. "
        "Dentro de uma string JSON com aspas duplas, ESCAPE aspas internas com \\\" "
        "ou use aspas simples dentro do comando (ex.: 'wget -q -O f.txt \"http://x\"'). "
        "NÃO ponha conteúdo longo dentro de argumentos de tool — para criar arquivos "
        "use write_file (uma chamada por arquivo, divida conteúdo grande com append_file). "
        "Comandos de shell: prefira uma linha curta, com ';' para encadear."
    )

    @staticmethod
    def _is_transient(msg: str) -> bool:
        """True se o erro é transitório de rede/servidor (vale a pena retry)."""
        m = msg.lower()
        return (
            "erro de conexão" in m
            or "reset" in m
            or "timed out" in m
            or "timeout" in m
            or "http 5" in m
        )

    def _chat(self, tools: list[dict[str, Any]]):
        """chat_completion com retry em JSON malformado e erro transiente de rede."""
        for _ in range(3):
            try:
                return self.llm.chat_completion(
                    self.history, tools=tools, max_tokens=self.max_tokens
                )
            except LLMError as e:
                msg = str(e).lower()
                if "parse tool call" in msg or "json" in msg:
                    self.history.append({"role": "user", "content": self._TOOL_JSON_HINT})
                elif self._is_transient(msg):
                    time.sleep(2)  # reset/timeout/5xx: espera o proxy recuperar
                else:
                    raise
        # Poda o contexto (overflow/truncação costuma ser a causa do JSON inválido)
        # e tenta uma última vez com tool calls antes de desistir.
        self._trim_history()
        try:
            return self.llm.chat_completion(
                self.history, tools=tools, max_tokens=self.max_tokens
            )
        except LLMError as e:
            msg = str(e).lower()
            if "parse tool call" not in msg and "json" not in msg and not self._is_transient(msg):
                raise
        # Última cartada: pede a resposta final SEM tools — não mata a missão.
        self.history.append({
            "role": "user",
            "content": (
                "As chamadas de ferramenta estão falhando por JSON inválido. "
                "ENCERRE agora: dê a resposta final em texto, SEM nenhuma chamada de tool."
            ),
        })
        return self.llm.chat_completion(self.history, tools=None, max_tokens=self.max_tokens)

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

                    # Guarda anti-loop de CONTEÚDO: se o modelo repete o mesmo
                    # texto de planejamento (mesmo com tools de args diferentes),
                    # injeta um nudge ao final do passo para sair do ciclo.
                    stuck = False
                    if content:
                        ckey = " ".join(content.split())[:160]
                        self._seen_contents[ckey] = self._seen_contents.get(ckey, 0) + 1
                        stuck = self._seen_contents[ckey] >= 2

                    # Detector de SEM-PROGRESSO: um passo é "estagnado" se TODAS
                    # as chamadas já tinham sido feitas (nenhuma nova).
                    new_call = False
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
                        # Guarda anti-repetição: a mesma chamada (tool+args) executa
                        # UMA vez; repetir vira aviso com o resultado anterior.
                        key = self._call_key(name, args)
                        if key in self._seen_calls:
                            prev_step, prev_out = self._seen_calls[key]
                            observation = (
                                f"⚠️ [REPETIÇÃO] você já executou '{name}' com estes argumentos "
                                f"no passo {prev_step}. NÃO repita — prossiga para o próximo passo. "
                                f"Resultado anterior (resumido): {prev_out[:400]}"
                            )
                        else:
                            # dispatch() impõe o gate; GateError propaga (bloqueio).
                            new_call = True
                            observation = guard_tool_output(compress_tool_output(self.registry.dispatch(name, args)))
                            self._seen_calls[key] = (steps, observation)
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
                    if new_call:
                        self._stalled_streak = 0
                    else:
                        self._stalled_streak += 1
                    if stuck or self._stalled_streak >= self._STALL_LIMIT:
                        self.history.append({"role": "user", "content": self._LOOP_NUDGE})
                else:
                    if not content.strip():
                        # Resposta vazia (o reasoning consumiu o orçamento de saída):
                        # injeta diretiva de concisão e CONTINUA, em vez de aceitar vazio.
                        self.history.append({
                            "role": "user",
                            "content": (
                                "Sua resposta anterior veio VAZIA — você gastou o orçamento "
                                "planejando/repetindo. Responda AGORA de forma CONCISA e "
                                "direta, SEM re-planejar, em poucas linhas."
                            ),
                        })
                        continue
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
