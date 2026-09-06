"""Sub-agentes: decompor uma missão em subtarefas auto-contidas com toolset restrito.

Um sub-agente é um `Orchestrator` (o mesmo loop ReAct) com um registry REDUZIDO
(só as tools relevantes à subtarefa) e um prompt focado. Isso reduz o contexto,
o loop e o custo — e permite que o orquestrador principal delegue trabalho
independente (recon de um host, análise de um CVE, escrita de um relatório) a
agentes especialistas.
"""

from __future__ import annotations

from typing import Any

from src.tools.registry import Tool, ToolRegistry

_DEFAULT_SYSTEM = (
    "Você é um sub-agente ESPECIALISTA de um orquestrador de red team. "
    "Execute SOMENTE a subtarefa abaixo, usando apenas as ferramentas disponíveis. "
    "Não saia do escopo da subtarefa e não delegue nada. Ao concluir, responda um "
    "RESUMO curto e objetivo: o que fez + o resultado concreto (veredito, achado, "
    "dados). Não re-planeje nem divague.\n\n"
    "SUBTAREFA:\n{objective}"
)


def run_subagent(
    llm: Any,
    registry: ToolRegistry,
    gate: Any,
    objective: str,
    tools: list[str],
    max_steps: int = 12,
    system_prompt: str | None = None,
) -> tuple[str, str, Any]:
    """Roda um sub-agente (mini Orchestrator) com toolset restrito.

    Devolve (resumo_final, status, sub_orchestrator). O sub-agente compartilha o
    MESMO llm e gate do orquestrador pai; o contexto/histórico é próprio.
    """
    from src.orchestrator import Orchestrator  # import tardio p/ evitar ciclo

    sub_reg = registry.subset(tools)
    if not sub_reg.names():
        return "ERRO: nenhuma das ferramentas informadas existe no registry.", "error", None
    prompt = system_prompt or _DEFAULT_SYSTEM.format(objective=objective)
    sub = Orchestrator(
        llm=llm,
        registry=sub_reg,
        system_prompt=prompt,
        max_steps=max_steps,
        max_history_messages=24,
        max_context_tokens=6000,
        max_tokens=1024,
    )
    result = sub.run(objective, gate)
    final = (result.get("final") or "").strip()
    status = result.get("status", "?")
    if not final:
        final = "(sub-agente não produziu resposta final)"
    return final, status, sub


def delegate_agent_tool(args: dict[str, Any], ctx: dict[str, Any]) -> str:
    """Tool do orquestrador: delega uma subtarefa auto-contida a um sub-agente."""
    objective = str(args.get("objective") or "").strip()
    tools = args.get("tools") or []
    max_steps = int(args.get("max_steps") or 10)
    if not objective:
        return "ERRO: informe 'objective' (a subtarefa auto-contida)."
    if not tools:
        return "ERRO: informe 'tools' (lista de nomes de ferramentas que o sub-agente pode usar)."
    if isinstance(tools, str):
        tools = [t.strip() for t in tools.split(",") if t.strip()]

    final, status, _ = run_subagent(
        ctx["llm"], ctx["registry"], ctx["gate"], objective, list(tools), max_steps=max_steps
    )
    return f"Sub-agente concluído (status={status}):\n{final}"


def build_agent_tools(registry: ToolRegistry, llm: Any, gate: Any) -> None:
    """Registra a tool delegate_agent, com acesso ao llm/gate do orquestrador pai."""
    ctx = {"llm": llm, "gate": gate, "registry": registry}
    registry.register(
        Tool(
            name="delegate_agent",
            description=(
                "Delega uma SUBTAREFA auto-contida a um sub-agente especialista "
                "(mesmo modelo, toolset restrito e contexto próprio), que devolve um "
                "resumo. Use para trabalho INDEPENDENTE que não precisa do contexto "
                "completo da missão (ex.: 'recon completo do host X' com tools "
                "['nmap_scan','version_cve_scan'], 'resuma as CVEs do produto Y' com "
                "['cve_lookup','nvd_search']). 'tools' = lista dos nomes das ferramentas "
                "que o sub-agente pode usar; 'max_steps' limita o loop (default 10). "
                "Reduz loop/contexto/custo vs. fazer tudo no loop principal."
            ),
            parameters={
                "type": "object",
                "properties": {
                    "objective": {"type": "string", "description": "Subtarefa auto-contida e específica."},
                    "tools": {"type": "array", "items": {"type": "string"},
                              "description": "Nomes das ferramentas permitidas ao sub-agente."},
                    "max_steps": {"type": "integer", "description": "Máx. de passos do sub-agente (default 10)."},
                },
                "required": ["objective", "tools"],
            },
            target_arg=None,
            func=lambda a: delegate_agent_tool(a, ctx),
        )
    )
