"""Worker leve (Qwen2.5-1.5B) — subtarefas baratas delegadas pelo orquestrador.

O orquestrador (7B) usa a tool `delegate_subtask` para descarregar tarefas
textuais simples (resumir, extrair, classificar, transformar) no worker,
poupando VRAM/tokens do modelo principal.
"""

from __future__ import annotations

from src.llm import LLMClient, LLMError
from src.tools.registry import Tool, ToolRegistry


class Worker:
    """Cliente do modelo worker (servidor separado, ex.: http://127.0.0.1:8081)."""

    def __init__(
        self,
        base_url: str = "http://127.0.0.1:8081",
        timeout: int = 300,
        client: LLMClient | None = None,
    ):
        self.client = client or LLMClient(base_url=base_url, timeout=timeout)

    def run_subtask(self, prompt: str, max_tokens: int = 512) -> str:
        resp = self.client.chat_completion(
            [{"role": "user", "content": prompt}],
            max_tokens=max_tokens,
            temperature=0.1,
        )
        return (resp.get("content") or "").strip()


def _delegate(worker: Worker, prompt: str) -> str:
    try:
        return worker.run_subtask(prompt)
    except LLMError as e:
        return f"ERRO ao delegar ao worker: {e}"
    except Exception as e:  # noqa: BLE001
        return f"ERRO ao delegar ao worker: {e}"


def build_worker_tools(registry: ToolRegistry, worker: Worker) -> None:
    registry.register(
        Tool(
            name="delegate_subtask",
            description=(
                "Delega uma subtarefa textual simples e auto-contida (resumir, "
                "extrair campos, classificar, transformar texto) ao worker leve e "
                "retorna o resultado. Use para tarefas baratas que não exigem "
                "raciocínio complexo nem ferramentas."
            ),
            parameters={
                "type": "object",
                "properties": {
                    "prompt": {
                        "type": "string",
                        "description": "A subtarefa textual completa para o worker.",
                    },
                },
                "required": ["prompt"],
            },
            func=lambda args: _delegate(worker, str(args.get("prompt", ""))),
            target_arg=None,
        )
    )
